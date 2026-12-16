<p align="center">
  <a href="./README_zh.md">简体中文</a> | English
</p>

# AegisOps — Enterprise SecOps, Attack Surface & SOAR Platform

> AegisOps — Threat Intelligence, Continuous Exposure Governance, AI Defense & Automated Incident Response Platform

AegisOps is an integrated enterprise security operations platform combining full-spectrum vulnerability intelligence (TIP), security media threat radar, host attack surface governance (205-rule runtime asset fingerprinting, port/weak-credential exposure & Ansible one-click remediation), AI defense rule generation, and automated Security Orchestration, Automation, and Response (SOAR).

Built around real-world enterprise SecOps workflows, the platform connects Executive Posture Overview, 01 Threat Monitoring & Alerting, 02 Incident Response & SOAR, 03 Asset Governance, 04 Security Detection & Monitoring, 05 Rule & Defense Capabilities, 06 Data Security Governance, and 07 Platform & System Management into a single closed loop, with instant Chinese / English UI switching.

The data layer ingests 7 official open vulnerability feeds plus 8 real-time security media RSS sources into PostgreSQL 16 keyed by standard `CVE-ID`, paired with Redis 7 real-time Pub/Sub, Celery SLA patrol workers, an integrated Attack Surface Governance engine, and a native AgenticSOC event detection backend — zero API key barriers, no rate limits, and ready to run via an 8-container Docker Compose stack.

---

## 1. Core Capabilities

### Overview: Executive Posture & Ops Command
- Real-Time Automatic Emergency Ticker (SSE Push): Continuously scrolls the highest-priority enterprise vulnerabilities blended with live authoritative security media headlines, backed by a scheduled backend RSS engine and instant `/api/hot-intel/stream` Server-Sent Events push so the frontend updates immediately whenever backend feeds refresh.
- Focused Network & Data Security Decision Dashboard: Displays 6 focused KPI cards spanning Network Security (P0 Emergency Vulnerabilities, Network Security Events across SOAR + AgenticSOC, Remediation Rate) and Data Security & Risk (Data Security Baseline Compliance Score, L3/L4 High-Sensitivity Data Assets, Pending Unified Risk Events), paired with TOP 6 hot vulnerabilities (with disclosure dates and one-click SOAR launch), an interactive recent CVE & high-risk disclosure curve, SOAR progress + AgenticSOC high-value attack intents, a dedicated dual panel highlighting Data Security Baseline Compliance Issues and Cross-Scenario Unified Risk Events, live security media feed, and 3-stage AI defense coverage. Powered by route-level code splitting, progressive non-blocking rendering, `sessionStorage` instant hydration, and backend startup/post-sync cache pre-warming.
- Bilingual Interface (`EN / 中文`): One-click header switcher translating all views, modals, drawers, status badges, and ECharts visualizations in real time while preserving code blocks untouched.

---

### 01 Threat Monitoring & Alerting

#### 1. Hot Threat Intel Radar
- Enterprise Component Noise Reduction: Built-in whitelist of 99 widely deployed enterprise components (OS kernels, Nginx/Tomcat/Spring/WebLogic, MySQL/PostgreSQL/Redis/Kafka/ClickHouse/Elasticsearch, Docker/Kubernetes/Harbor/Jenkins/GitLab, etc.) to filter out long-tail plugin noise.
- Real-Time Media Aggregation & Composite Scoring: Ingests RSS feeds from BleepingComputer, The Hacker News, Wiz Blog, Google Cloud Security, Reddit r/netsec, Reddit r/cybersecurity, Ars Technica, and Wired, combining mention velocity, user click counts, PoC maturity, network reachability, and EPSS/KEV into `hype_score`, `exploit_ease_score`, and `emergency_score`.
- AI Triage & One-Click Escalation: Invokes configured OpenAI-compatible LLMs (DeepSeek, OpenAI, Qwen, Ollama, etc.) to assess practical exploitability and remediation steps, with one-click SOAR incident creation.

#### 2. Vulnerability Trends (Submenu: Trends Dashboard / Vuln Library / Vendors & OSV)
- Trends Dashboard: All-time historical CVE total, current calendar year total, daily actual high/critical additions, daily actual updates, CISA KEV count, and public PoC count; switch between Day, Week, Month, Quarter, and Year to synchronize 1999–2026 trend area charts (with August 2024 NVD backlog spike callout), Three-Ring Overview, Flattened Venn Analysis (`Solvable x Exploit x Remote`), and multi-dimensional distributions.
- Vulnerability Library, PoC/KEV & Global Instant Search: Press `Cmd/Ctrl+K` for instant global search by CVE-ID, vendor, product, CWE, or keyword. Streamlined search bar with quick Day/Week/Month/Year pickers, collapsible Advanced Filters, live backfill from `CVEProject/cvelistV5` / Google OSV / FIRST EPSS, and full-context Detail Drawer linking directly to SOAR response or AI rules.
- Vendors & OSV Ecosystem Risk: Vendor Risk Treemap (7-step diverging risk heat map with All/Day/Week/Month/Quarter/Year ranges, metric switching, Top 40/60/100 toggles, and click-to-drill-down) plus OSV ecosystem breakdowns across `npm`, `PyPI`, `Go`, `Maven`, `NuGet`, `Packagist`, `RubyGems`, and `crates.io`.

#### 3. Alert Subscriptions & Multi-Channel Dispatch
- Supports DingTalk, Feishu (Lark), WeCom, SMS, and Email channels.
- Custom trigger conditions (Critical only, CISA KEV, EPSS threshold, specific vendors/components), one-click test delivery, and full `alert_logs` audit history.

---

### 02 Incident Response & SOAR

#### 4. SOAR Incident Response War Room (In-Page Tabs: Incident War Room / Work Orders & Archive / Playbook Orchestration / Responders & On-Call)
- Dual-Track Vulnerability & SOC Security Incident Response: Unified incident queue with All / Vulnerability / SOC Security Incident filters, explicit type badges, smart quick-launch input (accepting CVE IDs or SOC incident titles), dual-mode launch modal with SOC attack scenario presets (SSH brute-force breach, Webshell/reverse shell, L4 bulk data exfiltration, privilege/DDL abuse), one-click import from live AgenticSOC tickets and Unified Risk Audit open alerts, and a rapid SOC containment bar (Source IP Block, Host Micro-Isolation, Session Revocation, C2/Process Termination) persisted directly to the War Room SSE timeline.
- Focused 3-Tab War Room Layout: Organizes each active incident cleanly into Work Orders & Remediation, Discovery · Detection · Protection (3-stage loop), and Collaboration & Timeline (live SSE timeline + real IM group creation), while linking directly to 03 Asset Governance -> Asset Center and 04 Security Detection & Monitoring -> AgenticSOC Investigation.
- Cross-Incident Work Order Ledger & Historical Archive: Dedicated Work Orders & Archive submenu (`GET /api/v1/work-orders`) providing cross-incident search by work order ID, CVE, host, owner, business unit, and external ticket ID, with open/closed/SLA-overdue filters, CSV export, and one-click external ticketing dispatch.
- Visual Playbook Orchestration & ITSM Ticketing Integration:
  - Add, enable/disable, and reorder execution steps across 7 real action types: Role-Based Task Assignment (`role_assign`), Enterprise Asset Collision (`asset_match`), Attack Surface Scan & Auto-Fix (`edr_scan_fix`), 3-Stage AI Rule Binding (`ai_rule_bind`), External ITSM Ticket Dispatch (`itsm_ticket`), IM Group Webhook Notification (`im_webhook`), and External HTTP/REST API Callback (`http_callback`).
  - Native ITSM Connectors & Bi-Directional Sync: Built-in connector management (`/api/v1/ticket-connectors`) with connectivity testing for Jira, ServiceNow, Feishu Approval, DingTalk OA, ZenTao, and Custom REST ticketing systems, plus bi-directional callback webhook (`/soar/api/v1/work-orders/external-callback`) that automatically updates SOAR work orders and auto-closes incidents upon remote completion.
  - Role & Assignee Binding: Every step supports targeting standard operational roles (L1 On-Call, L2 Security, Product R&D, Business Ops, App Dev, Security Lead, or custom roles) and/or specific staff members (managed under Responders & On-Call), plus 100% real HTTP execution logging (`OK/FAILED/SKIPPED`, latency, status).
- Real Incident Chat Group Creation & Member Invite: Official OpenAPI integration for Feishu (`/open-apis/im/v1/chats`), DingTalk (`/chat/create`), and WeCom (`/cgi-bin/appchat/create`) to create dedicated incident war-room groups and invite selected role members directly from the War Room.
- Unified 3-Stage Loop (`01 Discovery -> 02 Detection -> 03 Protection`) & Live Attack Surface Actions: Follows an exposure-first progression — discovering host vulnerabilities, high-risk ports, weak auth/cleartext traffic, exposed API endpoints, and Nuclei/Python checks (`01 Discovery`), detecting active intrusion attempts via Suricata IDS, NDR traffic analytics, and Sigma/AgenticSOC (`02 Detection`), and verifying WAF virtual patch blocking and work-order remediation effectiveness (`03 Protection`) — paired with inline rescan, Ansible patching, and Redis Pub/Sub + SSE live timelines.

---

### 03 Asset Governance

#### 5. Independent Asset Center (Hosts / Databases / Containers / Websites / Collectors)
- Host Assets (Cloud API + PAM/Bastion + Open Agents + Manual): Unified CMDB ledger supporting cloud provider API integrations, PAM/Bastion host API sync, open-source agent heartbeats, and manual host entry (`POST /api/asset-platform/hosts`).
- Database Assets (API Sync + Manual + TCP/Protocol Probe): Supports manual registration or RDS/API discovery across PostgreSQL, MySQL, Redis, MongoDB, ClickHouse, Oracle, and SQL Server, paired with live TCP/handshake probing (`POST /api/asset-platform/databases/:id/scan`) measuring latency and banners.
- Website Assets (Root-Domain Discovery + Domain/IP HTTP & TLS Probe): Discovers active subdomains from root domains via concurrent DNS resolution (`POST /api/asset-platform/websites/discover-domain`), supports manual domain or IP entry, and extracts HTTP status, HTML titles, `Server`/tech stack headers, and TLS certificate issuers.
- Open-Source Collectors, Cloud/PAM Connectors & Ansible SSH: Integrates native 205-rule read-only fingerprint collectors (`v1.6.12`), an open-source agent onboarding gateway (`osquery`, `Telegraf`, `Node Exporter`, `Wazuh`, `Zabbix`, `Salt Minion` via `/api/asset-platform/agents/heartbeat`), encrypted Cloud/PAM/DB API connectors (`/api/asset-platform/integrations`), and agentless Ansible SSH collection.

---

### 04 Security Detection & Monitoring

#### 6. Exposure Detection (In-Page Tabs: Ports & Weak Passwords / Multi-Asset Vulnerability Scan)
- External & Internal Ports & Weak Credentials: Classifies internet-facing vs internal lateral exposure, high-risk ports (`SSH/RDP/Redis/MySQL/PostgreSQL/SMB`), weak-credential/unauthenticated services, and toxic combinations. Displays live port/service/category/running details inline with a clickable right-side detail panel showing host fingerprints, hardening advice, and one-click SOAR escalation.
- Multi-Asset Vulnerability Remediation: Scans Linux software, Windows, Web-CMS, Application, and Emergency vulnerabilities segmented across Host, Database, Container, and Website asset dimensions (`/edr/api/vulns?asset_type=...`); supports native Ansible SSH `yum/dnf/apt` one-click package patching, version rollback, and one-click escalation into SOAR.

#### 7. AgenticSOC Security Detection (Streamlined 5-Menu Operational Workflow + Toxic Combinations)
- Streamlined 5-Item Collapsible Sidebar Sub-Menu: Organizes all native AgenticSOC modules into 5 task-oriented entries while keeping low-frequency engine settings out of the main flow: Duty Console (`command`), Incidents & Audit (`Cases & 6-Agent Investigation` / `Unified Risk Audit` / `4-Layer Noise Reduction`), Asset Threats & Graph (`Asset Threat Story & Containment` / `Org Topology & Lateral Paths` / `Exposures & Toxic Combinations`), Rules & Agents (`Detection Models (DaC)` / `6-Agent Mesh`), and Integrations & Settings (`Data Sources (OCSF)` / `LLM Inference Setup` / `MCP Tools & Guardrails` / `Alerts & Ticketing` / `Token & Cost Quotas`).
- Cross-Domain Exposures & Toxic Combinations: Merges Attack Surface hosts/exposures/vulnerabilities, Asset Center hosts/agents, Data Security L3/L4 posture, Unified Risk Audit alerts, and live AgenticSOC attack intents per asset, ranking toxic combinations (assets combining 2+ active risk dimensions) at the top with one-click SOAR emergency escalation.
- Duty Console, Cases & 6-Agent Investigation: Full native React integration backed by `/agentic-soc/api/*` and PostgreSQL persistence, covering real-time incident tickets (`GET/PATCH /agentic-soc/api/v1/incident-tickets`), 6-agent collaborative investigation (`Classifier -> Indexer -> Collector -> Validator -> Adjudicator -> Dispatcher`), SSH brute-force replay validation, and one-click escalation into AegisOps SOAR.
- 4-Layer Log Noise Reduction & Detection-as-Code: Executes static detection, rule deduplication/flapping suppression, sliding-window correlation, and semantic prioritization (`/agentic-soc/api/private-cloud/noise-sim`), paired with versioned Detection-as-Code rules, staged rollout, and canary evaluation.
- Unified Risk Event Audit & Scenario-Based Rules: Consolidates database risk operations, data exfiltration / bulk export alerts, privilege abuse / failed login tracking, API anomalies, and host intrusion events under unified log ingestion (`POST /api/data-security/audit/ingest`) and configurable 5-scenario audit rules (`GET/POST /api/data-security/audit-rules`), supporting investigation closure and one-click SOAR escalation.

---

### 05 Rule & Defense Capabilities

#### 8. AI Detection & Defense Studio
- Connects to DeepSeek, OpenAI, Qwen, Google Gemini, local Ollama, or any OpenAI-compatible endpoint with optional AES-256-GCM API key encryption at rest.
- Per-channel enable/disable switches, unified API URL and key configuration, live connectivity testing with categorized error diagnostics (401/402/404/429/timeout/unreachable).
- Batch sequential task queue supporting ModSecurity WAF virtual patches, Suricata/Snort IDS rules, harmless Nuclei YAML templates, Sigma SIEM log rules, and Python compliance audit scripts, with live `PENDING/RUNNING/OK/REUSED/FAILED` status tracking and local rule deduplication.

---

### 06 Data Security Governance

#### 9. Data Security Center (6 In-Page Sub-Modules + AgenticSOC Audit Link)
- Data Assets (`db_table`, `api_endpoint`, `account_data`): Live PostgreSQL schema/table/column/row discovery (`information_schema` & `pg_class`), REST API sensitivity inventory, and platform/IAM account repositories.
- Data Lineage: End-to-end sensitive data propagation graph tracing upstream feeds, vulnerability tables, API gateways, SOAR work orders, and audit logs.
- Data Catalog: Tree-structured navigation organized by asset type (`db_table`, `api_endpoint`, `account_data`) and data domain on the left, paired with aggregate counts, sensitivity summaries, sortable detail tables, and field/column schema inspection on the right.
- Classification & Grading: Automated regex-based classification rules across `L1`-`L4` sensitivity levels with custom rule creation and live hit counters.
- Static Encryption & Dynamic API Masking: Separates static protection into Column Encryption (`column_encryption`, AES-256-GCM/scrypt bound to table columns and KMS key aliases) and Data Encryption (`data_encryption`, PostgreSQL TDE, backup archives, and TLS transit), paired with a Dynamic Masking & Field Encryption REST API (`POST /api/data-security/api-masking/transform`) supporting real-time PII/secret masking, AES-256-GCM field encryption/decryption, and SHA-256 pseudonymization.
- Data Security Baselines: Multi-domain compliance baseline inspection (`high` / `medium` / `low` risk filtering and on-demand `POST /api/data-security/baselines/scan`) across Identity Auth, Column Key Management, Data/Backup Encryption, Dynamic Masking/DLP, API Access Control, and Audit Retention; risk event auditing routes directly into AgenticSOC Unified Risk Audit.

---

### 07 Platform & System Management

#### 10. Data Source & Real-Time Media Broadcast Configuration Center
- CVE Vulnerability Feeds: Manage all 7 official feeds and custom data sources with Cron schedules, enable toggles, manual sync triggers, and `sync_logs` audit history.
- Unified 1-Hour Threat Intel Pipeline & Real-Time Broadcast Config: Visually enable/disable the aligned background schedule (`5 / 15 / 30 / 60 / 120 min`, defaulting to every 1 hour and taking effect immediately without restart). Each cycle sequentially executes: 1) Official `CVEProject/cvelistV5` Delta ZIP incremental sync (auto-backfilling missing days + latest hourly release up to today) -> 2) CISA KEV & FIRST EPSS sync -> 3) Security Media RSS fetch -> 4) Unified cache invalidation (Trends + Hot Intel) -> 5) Deduplicated high-risk alert subscription dispatch -> 6) Instant `/api/hot-intel/stream` SSE broadcast to all connected browsers. Also supports managing custom RSS/Atom sources with live per-feed status.

#### 11. Authentication, Security Audit & Live System Telemetry
- Real account registration and login with server-side SVG CAPTCHA, salted `scrypt` password hashing, SHA-256 session tokens, unified TIP + SOAR + Attack Surface admin RBAC, and `login_audit_logs`.
- Bottom-left live telemetry widget polling CPU usage, memory usage, database storage size, and active online users every 10 seconds.

---

## 2. Official Data Sources & Scale

All data is synced directly from official upstream feeds and public security media with zero mock data, joined via `cve_id`:

| Source | Official Repository / Feed | Coverage | Verified Volume |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | `https://github.com/CVEProject/cvelistV5` | Full CVE master records (1999–present), CVSS v3/v2, CWE, vendors & products | 424,661 CVEs (1999–2026) |
| Google OSV | `https://github.com/google/osv.dev` | Exact affected and fixed package version ranges across 8 ecosystems | 65,799 deduplicated ranges |
| CISA KEV | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` | Confirmed Known Exploited Vulnerabilities catalog | 1,821 KEV records |
| FIRST EPSS | `https://www.first.org/epss/` | 30-day exploitation probability and percentile scoring | 423,977 live scores |
| Exploit-DB | `https://gitlab.com/exploit-database/exploitdb` | Verified public exploit index mapping | 33,237 mappings |
| Nuclei Templates | `https://github.com/projectdiscovery/nuclei-templates` | Official harmless automated detection YAML templates | 4,955 templates |
| PoC-in-GitHub | `https://github.com/nomi-sec/PoC-in-GitHub` | Public GitHub PoC/EXP repository index | 19,133 public PoCs |
| Security Media RSS (8 Feeds) | BleepingComputer / THN / Wiz / Google Cloud / Reddit / Ars / Wired | Real-time media hype signals and automatic CVE extraction | Incremental scheduled sync |

---

## 3. Architecture & Directory Structure

```mermaid
flowchart LR
  User["Browser (React 19 + TypeScript + Tailwind v4 + ECharts 5 + EN/ZH)"] --> Nginx["Nginx 1.27 (:8080 Dynamic DNS Proxy)"]
  Nginx -->|"/api/*"| Backend["TIP Backend (Node.js 22 + Express 5 :3001)"]
  Nginx -->|"/soar/* SSE"| SoarAPI["SOAR API (Python 3.11 + FastAPI :8000)"]
  Nginx -->|"/edr/*"| EdrSvc["Attack Surface / EDR Engine (Python 3.12 + Ansible :8088)"]
  Nginx -->|"/agentic-soc/api/*"| SocSvc["AgenticSOC Engine (Fastify + TypeScript :8787)"]
  Backend --> PG["PostgreSQL 16 (:5432 Unified DB)"]
  SoarAPI --> PG
  SocSvc --> PG
  SoarAPI <-->|Pub/Sub & Broker| Redis["Redis 7 (:6379)"]
  SoarWorker["SOAR Worker (Celery + Beat SLA Checks)"] <--> Redis
  SoarWorker --> PG
  SoarAPI <-->|Host Discovery & Fix| EdrSvc
  EdrSvc -->|Admin Auth Verify| Backend
  Ingest["7-Source Sync Engine (real_ingest.py)"] -->|Full/Incremental Ingest| PG
  Backend -->|AI Rules & Triage| LLM["DeepSeek / OpenAI / Qwen / Gemini / Ollama"]
  Backend -->|Alert Dispatch| AlertCh["DingTalk / Feishu / WeCom / SMS / Email"]
  SoarAPI -->|Group Create / Webhooks / APIs| ExtSys["Feishu / DingTalk / WeCom / Jira / ITSM / WAF"]
```

```text
aegisops/
├── docker-compose.yml           # 8-container stack (PG16 + Redis7 + Backend + SOAR API + Worker + EDR/Ansible + AgenticSOC + Frontend)
├── agentic-soc/                 # AgenticSOC detection engine (Fastify / TypeScript / OCSF & 4-layer noise reduction)
├── .env.example                 # Production security & RBAC environment template
├── deploy/
│   └── nginx-https.conf.example # Production TLS 1.2/1.3 HTTPS edge reverse-proxy template
├── scripts/
│   └── backup_and_sync.sh       # Automated PG + SQLite daily backup & incremental 7-feed sync
├── Dockerfile.backend           # Node.js 22 TIP backend image
├── Dockerfile.frontend          # Vite build + Nginx 1.27 static hosting & dynamic DNS reverse proxy
├── nginx.conf                   # Routing, /api, /soar (SSE) and /edr proxy & security headers
├── edr/                         # Attack Surface Governance Engine (Python 3.12 + Ansible SSH)
│   ├── Dockerfile               # Includes openssh-client, sshpass & ansible-core
│   ├── client/                  # v1.6.12 205-rule read-only Python & Go asset collectors
│   └── server/                  # Host inventory, exposure surface, 5-type vuln scan, Ansible fix & rollback
├── server/                      # TIP Backend (Node.js 22 / Express 5)
│   ├── db.js                    # PostgreSQL pool & schema initialization
│   ├── index.js                 # Express 5 REST API (with dashboard TTL cache & /api/auth/verify-admin)
│   ├── sync/real_ingest.py      # 7-source full/staged ingestion script (Python stdlib only)
│   └── services/                # hotIntelEngine, aiRuleEngine, alertEngine, authService, liveCveLookup, securityGuard (AES-256-GCM)
├── soar/                        # SOAR Engine (Python 3.11 / FastAPI / Celery)
│   └── src/secops_soar/
│       ├── main.py              # Unified Bearer / session RBAC middleware
│       ├── api/                 # Incidents, work orders, assets, responders, playbooks, IM groups, EDR bridge & SSE
│       └── application/         # playbook_executor, im_group_service, edr_client, timeline_service, battle_report_service
└── src/                         # Unified Frontend (React 19 / TypeScript / Tailwind v4 / ECharts 5)
    ├── i18n/                    # Full EN/ZH bilingual context, DOM translator & ECharts option translator
    └── components/              # ExecutiveDashboard, HotIntel, Dashboard, VulnLibrary, SoarCenter, SoarPlaybookManager, EdrGovernance, Vendors, Alerts, AiStudio, SyncCenter, AuthModal, SecurityAudit
```

---

## 4. Quick Start & Production Deployment

### Prerequisites
- Docker & Docker Compose (runs all 7 containers)
- Python 3.9+, `curl`, `git` (only needed to run `real_ingest.py`; uses Python standard library only)
- Outbound network access to GitHub, CISA, FIRST, and Google OSV static feeds

### 1. Configure Environment & Start the 7-Container Stack
```bash
git clone https://github.com/madman4/AegisOps.git
cd AegisOps
cp .env.example .env
# Edit .env to set strong POSTGRES_PASSWORD, APP_SECRET_KEY, and REQUIRE_AUTH=true for production
docker compose up -d --build
```

Once containers are healthy:
- Web Console: `http://localhost:8080`
- TIP Backend Health: `http://127.0.0.1:3001/api/health`
- SOAR Engine Health: `http://localhost:8080/soar/health/live`
- Attack Surface Engine: `http://127.0.0.1:8088/api/overview`

### 2. Sync All 7 Official Vulnerability Feeds
```bash
python3 server/sync/real_ingest.py --stage all
```
Incremental stage refresh (`kev`, `epss`, `nuclei`, `poc_github`, `osv`, `finalize`) and daily automated backups can be scheduled via `scripts/backup_and_sync.sh`.

### 3. Collect Host / Container Asset Fingerprints
Run the read-only v1.6.12 collector on any Linux/macOS/Windows server to populate Attack Surface Governance:
```bash
python3 edr/client/python/collect_server_info_v1.6.12_20261211.py \
  -r edr/client/rules/services.yaml \
  --submit http://<PLATFORM_HOST>:8080/edr/api/ingest
```

### 4. Default Credentials
- Initial admin account: `admin` / `Admin@2026` (change immediately after first login in production).

---

## 5. Security Design Highlights

- Unified TIP + SOAR + Attack Surface RBAC: When `REQUIRE_AUTH=true` is enabled in `.env`, all mutating APIs across `/api/*`, `/soar/api/v1/*`, and `/edr/api/*` enforce active `user_sessions` admin authentication or static `ADMIN_API_TOKEN`.
- AES-256-GCM Secret Encryption at Rest: Setting `APP_SECRET_KEY` encrypts stored AI API keys with authenticated AES-256-GCM (`enc:v1:...`), while masking secrets on all frontend responses.
- SQL Injection & SSRF Protection: 100% parameterized queries; outbound AI, webhook, and SOAR HTTP callbacks block cloud metadata/link-local IPs and support `SOAR_CALLBACK_ALLOWLIST`.
- Minimal Port Exposure & TLS Ready: PostgreSQL, Redis, TIP API, SOAR API, and Attack Surface API bind internally or to `127.0.0.1`; deploy `deploy/nginx-https.conf.example` at the edge for TLS 1.2/1.3 termination.

---

## 6. Upstream Data Licensing & Disclaimer

This repository does not bundle, host, or redistribute any upstream vulnerability datasets or exploit code (PoC/EXP). All data is synced locally by the operator directly from official public feeds:

| Source | Publisher | License / Terms | Integration Scope |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | CVE Program / MITRE | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | Publicly free for commercial and non-commercial use; retains standard CVE IDs and attribution |
| CISA KEV | U.S. CISA | Public Domain | References official KEV status and due dates |
| Google OSV | Google (`osv.dev`) | CC-BY-4.0 (data) | Attributes affected/fixed version ranges to Google OSV |
| FIRST EPSS | FIRST.org | [EPSS Terms of Use](https://www.first.org/epss/) | Retains attribution; used for risk prioritization |
| Nuclei Templates | ProjectDiscovery | MIT License | Indexes CVE metadata and official links only; does not redistribute template source |
| Exploit-DB | OffSec | GPL v2/v3 (scripts) | Parses `files_exploits.csv` metadata and links only; does not host exploit scripts |
| PoC-in-GitHub | `nomi-sec` & authors | Per-repository licenses | Indexes CVE-ID and GitHub repository links only; does not host third-party PoC code |

1. Authorized Defensive Use Only: This platform is intended strictly for enterprise defensive vulnerability management, attack surface assessment, incident response orchestration, and security rule engineering on authorized systems.
2. Provided As-Is: All vulnerability data, scores, media summaries, and host scan results are provided as-is without warranty of absolute completeness.
3. Mandatory Review Before Production Rollout: AI-generated WAF/IDS/Nuclei/Sigma/Python artifacts and Ansible package remediation jobs must undergo human review and snapshot/canary verification before production execution.
