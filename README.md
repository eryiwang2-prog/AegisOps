<p align="center">
  <a href="./README_zh.md">简体中文</a> | English
</p>

# AegisOps — Enterprise SecOps, Attack Surface & SOAR Platform

> AegisOps — Threat Intelligence, Continuous Exposure Governance, AI Defense & Automated Incident Response Platform

AegisOps is an integrated enterprise security operations platform combining full-spectrum vulnerability intelligence (TIP), security media threat radar, host attack surface governance (205-rule runtime asset fingerprinting, port/weak-credential exposure & Ansible one-click remediation), AI defense rule generation, and automated Security Orchestration, Automation, and Response (SOAR).

Built around real-world enterprise SecOps workflows, the platform connects Executive Posture Overview, 01 Threat Monitoring & Alerting, 02 Incident Response & SOAR, 03 Detection, Defense & Telemetry, and 04 Platform & System Management into a single closed loop, with instant Chinese / English UI switching.

The data layer ingests 7 official open vulnerability feeds plus 8 real-time security media RSS sources into PostgreSQL 16 keyed by standard `CVE-ID`, paired with Redis 7 real-time Pub/Sub, Celery SLA patrol workers, and an integrated Attack Surface Governance engine — zero API key barriers, no rate limits, and ready to run via a 7-container Docker Compose stack.

---

## Interface Preview

### Executive Posture & Ops Command
<img src="./docs/screenshots/01-executive-dashboard.png" alt="Executive Posture & Ops Command" width="100%" />

### Hot Threat Intel Radar (Enterprise Component Prioritization)
<img src="./docs/screenshots/02-hot-intel.png" alt="Hot Threat Intel Radar" width="100%" />

### Vulnerability Trends & Analytics
<img src="./docs/screenshots/03-vuln-trends.png" alt="Vulnerability Trends & Analytics" width="100%" />

### Vulnerability Library & Instant Search
<img src="./docs/screenshots/04-vuln-library.png" alt="Vulnerability Library" width="100%" />

### Vendors & OSV Ecosystem Risk Treemap
<img src="./docs/screenshots/05-vendors-treemap.png" alt="Vendors & OSV Ecosystem Risk Treemap" width="100%" />

### High-Risk Alert Subscriptions & Multi-Channel Dispatch
<img src="./docs/screenshots/06-alert-subscriptions.png" alt="Alert Subscriptions" width="100%" />

### SOAR Incident Response War Room
<img src="./docs/screenshots/07-soar-war-room.png" alt="SOAR Incident Response War Room" width="100%" />

### Attack Surface Governance — Asset Center
<img src="./docs/screenshots/08-attack-surface-assets.png" alt="Attack Surface Asset Center" width="100%" />

### Attack Surface Governance — External/Internal Ports & Weak Credentials
<img src="./docs/screenshots/09-attack-surface-exposures.png" alt="External and Internal Ports & Weak Credentials" width="100%" />

### Attack Surface Governance — Host Vulnerability Remediation
<img src="./docs/screenshots/10-attack-surface-vulns.png" alt="Host Vulnerability Remediation" width="100%" />

### AI Defense Studio
<img src="./docs/screenshots/11-ai-studio.png" alt="AI Defense Studio" width="100%" />

---

## 1. Core Capabilities

### Overview: Executive Posture & Ops Command
- Real-Time Automatic Emergency Ticker (SSE Push): Continuously scrolls the highest-priority enterprise vulnerabilities blended with live authoritative security media headlines, backed by a scheduled backend RSS engine and instant `/api/hot-intel/stream` Server-Sent Events push so the frontend updates immediately whenever backend feeds refresh.
- Focused Decision Dashboard: Displays 4 high-signal KPI cards (P0 Immediate, Active Incidents, Work-Order Closure Rate, Full CVE Intelligence), a compact single-line TOP 6 hot vulnerability list with one-click incident launch, active SOAR progress, live security media feed (with quick source config jump), and 3-stage defense health. Powered by route-level code splitting (78% smaller initial JS bundle), progressive non-blocking rendering, `sessionStorage` instant hydration, and backend startup/post-sync cache pre-warming.
- Bilingual Interface (`EN / 中文`): One-click header switcher translating all views, modals, drawers, status badges, and ECharts visualizations in real time while preserving code blocks untouched.

---

### 01 Threat Monitoring & Alerting

#### 1. Hot Threat Intel Radar
- Enterprise Component Noise Reduction: Built-in whitelist of 99 widely deployed enterprise components (OS kernels, Nginx/Tomcat/Spring/WebLogic, MySQL/PostgreSQL/Redis/Kafka/ClickHouse/Elasticsearch, Docker/Kubernetes/Harbor/Jenkins/GitLab, etc.) to filter out long-tail plugin noise.
- Real-Time Media Aggregation & Composite Scoring: Ingests RSS feeds from BleepingComputer, The Hacker News, Wiz Blog, Google Cloud Security, Reddit r/netsec, Reddit r/cybersecurity, Ars Technica, and Wired, combining mention velocity, user click counts, PoC maturity, network reachability, and EPSS/KEV into `hype_score`, `exploit_ease_score`, and `emergency_score`.
- AI Triage & One-Click Escalation: Invokes configured OpenAI-compatible LLMs (DeepSeek, OpenAI, Qwen, Ollama, etc.) to assess practical exploitability and remediation steps, with one-click SOAR incident creation.

#### 2. Vulnerability Trends & Analytics
- Fixed Core KPI Cards: All-time historical CVE total, current calendar year total, daily actual high/critical additions, daily actual updates, CISA KEV count, and public PoC count.
- Dynamic Time Granularity: Switch between Day, Week, Month, Quarter, and Year to synchronize all downstream charts.
- 1999–2026 Historical Trend Charts: Full timeline volume and severity stacked area charts with interactive `dataZoom` scrubbing and an inline callout explaining the August 2024 NVD backlog clearance spike.
- Three-Ring Overview & Flattened Venn Analysis: Tracks `Pre-NVD`, `New`, and `Updated` volumes alongside a `Solvable x Exploit x Remote` intersection chart with click-to-drill-down filtering.
- Monthly Prioritized Vulnerability Report & Multi-Dimensional Distributions: Breakdowns across CVSS v3, CVSS v2, EPSS probability, PoC evidence tiers, severity, CWE, and OSV ecosystems.

#### 3. Vulnerability Library, PoC/KEV & Global Instant Search
- Press `Cmd/Ctrl+K` for instant global search by CVE-ID, vendor, product, CWE, or keyword. Streamlined search bar with quick Day/Week/Month/Year pickers, collapsible Advanced Filters (vendors, severity, CISA KEV, Public PoC, remote exploit, patch status, PoC tier, OSV ecosystem), and a compact clickable risk summary strip.
- Live Upstream Backfill: Searching any standard `CVE-YYYY-NNNN+` not yet in the local database triggers live lookup against `CVEProject/cvelistV5`, Google OSV, and FIRST EPSS with automatic local persistence.
- Full-Context Detail Drawer: Displays CVSS v3/v2, EPSS percentile, CISA KEV status, exact Google OSV affected/fixed version ranges, tiered PoC evidence chain (Tier 1 CISA KEV -> Tier 2 Nuclei/Exploit-DB -> Tier 3 PoC-in-GitHub), plus direct links to launch SOAR response or generate AI rules.

#### 4. Vendors & OSV Ecosystem Risk
- Vendor Risk Treemap: High-contrast 7-step diverging risk heat map (high-risk ratio from red to green) where tile area represents vulnerability volume. Supports All/Day/Week/Month/Quarter/Year ranges, metric switching (Total / Critical+High / KEV / Public PoC), hiding `Unknown`, Top 40/60/100 toggles, live summary cards, and click-to-drill-down.
- OSV Ecosystem Breakdown: Aggregates impacted vulnerabilities across `npm`, `PyPI`, `Go`, `Maven`, `NuGet`, `Packagist`, `RubyGems`, and `crates.io`.

#### 5. Alert Subscriptions & Multi-Channel Dispatch
- Supports DingTalk, Feishu (Lark), WeCom, SMS, and Email channels.
- Custom trigger conditions (Critical only, CISA KEV, EPSS threshold, specific vendors/components), one-click test delivery, and full `alert_logs` audit history.

---

### 02 Incident Response & SOAR

#### 6. SOAR Incident Response War Room
- Focused 3-Tab War Room Layout: Organizes each active incident cleanly into Work Orders & Remediation, Detection & Defense (3-stage loop), and Collaboration & Timeline (live SSE timeline + real IM group creation), while linking directly to the single authoritative Asset Center instead of duplicating CMDB tables.
- Incident Creation: Quick launch by CVE-ID or full launch modal supporting custom security incidents, severity, SLA hours, incident lead, and playbook selection.
- Visual Playbook Orchestration:
  - Add, enable/disable, and reorder execution steps across 6 real action types: Role-Based Task Assignment (`role_assign`), Enterprise Asset Collision (`asset_match`), Attack Surface Scan & Auto-Fix (`edr_scan_fix`), 3-Stage AI Rule Binding (`ai_rule_bind`), IM Group Webhook Notification (`im_webhook`), and External HTTP/REST API Callback (`http_callback`).
  - Role & Assignee Binding: Every step supports targeting standard operational roles (L1 On-Call, L2 Security, Product R&D, Business Ops, App Dev, Security Lead, or custom roles) and/or specific staff members. Execution automatically creates work orders for on-call staff, injects real `@` mentions in Feishu/DingTalk/WeCom cards, and passes `{{target_role}}`, `{{assignees}}`, `{{assignee_phones}}`, and `{{assignee_emails}}` to external Jira/ITSM/WAF APIs.
  - 100% Real Execution & Step Audit: Dry-run simulation is disabled by default; every webhook and API step performs real HTTP requests and logs `OK/FAILED/SKIPPED`, latency (ms), and actual HTTP status/response.
- Real Incident Chat Group Creation & Member Invite: Official OpenAPI integration for Feishu (`/open-apis/im/v1/chats`), DingTalk (`/chat/create`), and WeCom (`/cgi-bin/appchat/create`) to create dedicated incident war-room groups and invite selected role members directly from the War Room.
- Unified 3-Stage Defense Loop (`01 Detection -> 02 Protection -> 03 Security Monitoring`):
  - Stage 01 Detection unifies both protocol/script detection (Nuclei & Python audit rules) AND live Attack Surface detection (host vulnerabilities, high-risk ports, and weak-credential/auth exposures).
  - Stage 02 Protection surfaces WAF / ModSecurity virtual patches with one-click deployment tracking.
  - Stage 03 Security Monitoring tracks Suricata IDS & Sigma SIEM log detection rules.
- Live Attack Surface Actions in Work Orders: Rescan impacted hosts, import exposed hosts into work orders, and trigger Ansible package remediation directly from the Work Orders bar, backed by Redis Pub/Sub + SSE live operational timelines.

---

### 03 Detection, Defense & Telemetry

#### 7. Attack Surface Governance (3-Level Module)
- Asset Center (205-Rule Fingerprint Collection): Single authoritative asset inventory powered by the read-only Python/Go collector (`v1.6.12`) covering 205 software/component rules across OS, runtimes, Web/Middleware, databases, MQ, cloud-native containers, Java SCA (`BOOT-INF/lib`, `WEB-INF/lib`), Python `*.dist-info`, and system libraries (`OpenSSL`, `glibc`, `libcurl`, `sudo`, etc.). Supports direct `--submit` reporting, CSV/JSON snapshot upload, API Push/Pull connectors, and Ansible SSH connectors.
- External & Internal Ports & Weak Credentials: Classifies internet-facing vs internal lateral exposure, high-risk ports (`SSH/RDP/Redis/MySQL/PostgreSQL/SMB`), weak-credential/unauthenticated services, and toxic combinations. Displays live port/service/category/running details inline with a clickable right-side detail panel showing host fingerprints, hardening advice, and one-click SOAR escalation.
- Vulnerability Remediation (5-Category Scan & One-Click Fix): Scans Linux software, Windows, Web-CMS, Application, and Emergency vulnerabilities across host snapshots; supports native Ansible SSH `yum/dnf/apt` one-click package patching, version rollback, and one-click escalation into SOAR.

#### 8. AI Defense Studio
- Connects to DeepSeek, OpenAI, Qwen, Google Gemini, local Ollama, or any OpenAI-compatible endpoint with optional AES-256-GCM API key encryption at rest.
- Per-channel enable/disable switches, unified API URL and key configuration, live connectivity testing with categorized error diagnostics (401/402/404/429/timeout/unreachable).
- Batch sequential task queue supporting ModSecurity WAF virtual patches, Suricata/Snort IDS rules, harmless Nuclei YAML templates, Sigma SIEM log rules, and Python compliance audit scripts, with live `PENDING/RUNNING/OK/REUSED/FAILED` status tracking and local rule deduplication.

---

### 04 Platform & System Management

#### 9. Data Source & Real-Time Media Broadcast Configuration Center
- CVE Vulnerability Feeds: Manage all 7 official feeds and custom data sources with Cron schedules, enable toggles, manual sync triggers, and `sync_logs` audit history.
- Unified 1-Hour Threat Intel Pipeline & Real-Time Broadcast Config: Visually enable/disable the aligned background schedule (`5 / 15 / 30 / 60 / 120 min`, defaulting to every 1 hour and taking effect immediately without restart). Each cycle sequentially executes: 1) Official `CVEProject/cvelistV5` Delta ZIP incremental sync (auto-backfilling missing days + latest hourly release up to today) -> 2) CISA KEV & FIRST EPSS sync -> 3) Security Media RSS fetch -> 4) Unified cache invalidation (Trends + Hot Intel) -> 5) Deduplicated high-risk alert subscription dispatch -> 6) Instant `/api/hot-intel/stream` SSE broadcast to all connected browsers. Also supports managing custom RSS/Atom sources with live per-feed status.

#### 10. Authentication, Security Audit & Live System Telemetry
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
  Backend --> PG["PostgreSQL 16 (:5432 Unified DB)"]
  SoarAPI --> PG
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
├── docker-compose.yml           # 7-container stack (PG16 + Redis7 + Backend + SOAR API + Worker + EDR/Ansible + Frontend)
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
