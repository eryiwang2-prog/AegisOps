import pg from 'pg';

const { Pool } = pg;

const DATABASE_URL =
  process.env.DATABASE_URL || 'postgresql://vulnhub:vulnhub123@localhost:5432/vulnhub';

export const pool = new Pool({
  connectionString: DATABASE_URL,
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
});

export async function waitForDatabase(retries = 20, delayMs = 1500) {
  for (let i = 1; i <= retries; i++) {
    try {
      const client = await pool.connect();
      client.release();
      console.log('[PG] Connected to PostgreSQL successfully.');
      return;
    } catch (err) {
      console.log(`[PG] Waiting for PostgreSQL (${i}/${retries}): ${err.message}`);
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
  throw new Error('Failed to connect to PostgreSQL after retries.');
}

export async function initSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS vulnerabilities (
      cve_id TEXT PRIMARY KEY,
      avd_id TEXT,
      title TEXT NOT NULL,
      description TEXT,
      severity TEXT NOT NULL,
      cvss_v3_score REAL,
      cvss_v3_vector TEXT,
      cvss_v2_score REAL,
      cvss_v2_vector TEXT,
      cwe_id TEXT,
      cwe_name TEXT,
      vendor TEXT,
      product TEXT,
      ecosystem TEXT,
      published_date TEXT NOT NULL,
      updated_date TEXT NOT NULL,
      state TEXT DEFAULT 'PUBLISHED',
      is_solvable INTEGER DEFAULT 0,
      is_remotely_exploitable INTEGER DEFAULT 0,
      has_public_exploit INTEGER DEFAULT 0,
      is_kev INTEGER DEFAULT 0,
      kev_date_added TEXT,
      kev_due_date TEXT,
      kev_ransomware TEXT,
      epss_score REAL DEFAULT 0,
      epss_percentile REAL DEFAULT 0,
      exploit_maturity TEXT DEFAULT 'Unproven',
      poc_count INTEGER DEFAULT 0,
      remediation TEXT,
      references_json JSONB DEFAULT '[]'::jsonb,
      sources_json JSONB DEFAULT '[]'::jsonb
    );

    CREATE INDEX IF NOT EXISTS idx_vuln_published ON vulnerabilities(published_date);
    CREATE INDEX IF NOT EXISTS idx_vuln_updated ON vulnerabilities(updated_date);
    CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity);
    CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(is_kev);
    CREATE INDEX IF NOT EXISTS idx_vuln_vendor ON vulnerabilities(vendor);
    CREATE INDEX IF NOT EXISTS idx_vuln_cvss3 ON vulnerabilities(cvss_v3_score);
    CREATE INDEX IF NOT EXISTS idx_vuln_epss ON vulnerabilities(epss_score);

    CREATE TABLE IF NOT EXISTS osv_affected (
      id SERIAL PRIMARY KEY,
      cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
      osv_id TEXT,
      ecosystem TEXT,
      package_name TEXT,
      introduced_version TEXT,
      fixed_version TEXT,
      affected_range TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_osv_cve ON osv_affected(cve_id);

    CREATE TABLE IF NOT EXISTS poc_evidences (
      id SERIAL PRIMARY KEY,
      cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
      source TEXT NOT NULL,
      tier INTEGER NOT NULL,
      ref_id TEXT,
      title TEXT,
      url TEXT,
      stars INTEGER DEFAULT 0,
      verified INTEGER DEFAULT 0,
      snippet TEXT,
      created_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_poc_cve ON poc_evidences(cve_id);
    CREATE INDEX IF NOT EXISTS idx_poc_source ON poc_evidences(source);

    -- Data Source Configuration & Maintenance
    CREATE TABLE IF NOT EXISTS sync_sources (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT DEFAULT '自定义源',
      sync_method TEXT DEFAULT '静态 JSON 直链',
      source_url TEXT NOT NULL,
      cron_expr TEXT DEFAULT '0 2 * * *',
      enabled BOOLEAN DEFAULT TRUE,
      headers_json JSONB DEFAULT '{}'::jsonb,
      record_count INTEGER DEFAULT 0,
      last_sync_at TIMESTAMPTZ,
      status TEXT DEFAULT 'SYNCED',
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS sync_logs (
      id SERIAL PRIMARY KEY,
      source_id TEXT NOT NULL REFERENCES sync_sources(id) ON DELETE CASCADE,
      status TEXT NOT NULL,
      fetched_count INTEGER DEFAULT 0,
      matched_count INTEGER DEFAULT 0,
      message TEXT,
      duration_ms INTEGER DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sync_logs_source ON sync_logs(source_id, created_at DESC);

    -- High-Risk Alert Channels & Subscriptions (DingTalk / Feishu / WeCom / SMS / Email)
    CREATE TABLE IF NOT EXISTS alert_channels (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      channel_type TEXT NOT NULL,
      config_json JSONB DEFAULT '{}'::jsonb,
      enabled BOOLEAN DEFAULT TRUE,
      last_test_at TIMESTAMPTZ,
      last_test_status TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS alert_subscriptions (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      enabled BOOLEAN DEFAULT TRUE,
      severities TEXT[] DEFAULT ARRAY['CRITICAL','HIGH']::TEXT[],
      only_kev BOOLEAN DEFAULT FALSE,
      only_public_poc BOOLEAN DEFAULT FALSE,
      min_cvss REAL DEFAULT 7.0,
      min_epss REAL DEFAULT 0.0,
      vendor_keywords TEXT[] DEFAULT ARRAY[]::TEXT[],
      channel_ids TEXT[] DEFAULT ARRAY[]::TEXT[],
      notify_freq TEXT DEFAULT 'realtime',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS alert_logs (
      id SERIAL PRIMARY KEY,
      subscription_id TEXT,
      channel_id TEXT,
      channel_type TEXT,
      cve_id TEXT,
      title TEXT,
      status TEXT NOT NULL,
      response_detail TEXT,
      payload_preview TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_alert_logs_created ON alert_logs(created_at DESC);

    -- AI Channels & Automated Detection/Defense Rules
    CREATE TABLE IF NOT EXISTS ai_channels (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      provider TEXT NOT NULL,
      base_url TEXT NOT NULL,
      api_key TEXT DEFAULT '',
      model_name TEXT NOT NULL,
      temperature REAL DEFAULT 0.2,
      is_default BOOLEAN DEFAULT FALSE,
      enabled BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ai_generated_rules (
      id TEXT PRIMARY KEY,
      cve_id TEXT,
      ai_channel_id TEXT,
      rule_type TEXT NOT NULL,
      title TEXT NOT NULL,
      input_poc TEXT,
      generated_code TEXT NOT NULL,
      explanation TEXT,
      mode TEXT DEFAULT 'builtin_engine',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_ai_rules_cve ON ai_generated_rules(cve_id, created_at DESC);

    -- User Authentication, MFA, Sessions & Login Audit Logs
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      phone TEXT UNIQUE,
      wechat_openid TEXT UNIQUE,
      wechat_nickname TEXT,
      password_hash TEXT NOT NULL,
      role TEXT DEFAULT 'analyst',
      mfa_sms_enabled BOOLEAN DEFAULT FALSE,
      status TEXT DEFAULT 'ACTIVE',
      last_login_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS user_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ip_address TEXT,
      user_agent TEXT,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);

    CREATE TABLE IF NOT EXISTS auth_verifications (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      target TEXT,
      code TEXT NOT NULL,
      payload_json JSONB DEFAULT '{}'::jsonb,
      used BOOLEAN DEFAULT FALSE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_verif_expires ON auth_verifications(expires_at);

    CREATE TABLE IF NOT EXISTS login_audit_logs (
      id SERIAL PRIMARY KEY,
      user_id TEXT,
      username TEXT,
      phone TEXT,
      auth_method TEXT NOT NULL,
      status TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      detail TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_login_audit_created ON login_audit_logs(created_at DESC);

    -- Hot Threat Intelligence Articles (Security Media / Reddit / Vendor Blogs) & Hotspot Scores
    CREATE TABLE IF NOT EXISTS intel_articles (
      id TEXT PRIMARY KEY,
      source_domain TEXT NOT NULL,
      source_name TEXT NOT NULL,
      title TEXT NOT NULL,
      url TEXT UNIQUE NOT NULL,
      summary TEXT DEFAULT '',
      published_at TIMESTAMPTZ DEFAULT NOW(),
      extracted_cves TEXT[] DEFAULT '{}',
      matched_components TEXT[] DEFAULT '{}',
      hype_keywords TEXT[] DEFAULT '{}',
      authority_weight REAL DEFAULT 1.0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_intel_articles_pub ON intel_articles(published_at DESC);

    CREATE TABLE IF NOT EXISTS intel_hotspots (
      cve_id TEXT PRIMARY KEY,
      click_count INTEGER DEFAULT 0,
      media_mentions INTEGER DEFAULT 0,
      hype_score REAL DEFAULT 0,
      exploit_ease_score REAL DEFAULT 0,
      emergency_score REAL DEFAULT 0,
      matched_components TEXT[] DEFAULT '{}',
      ai_verdict TEXT,
      ai_exploit_difficulty TEXT,
      ai_summary TEXT,
      ai_analyzed_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS intel_media_feeds (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      domain TEXT NOT NULL,
      url TEXT NOT NULL,
      weight REAL DEFAULT 1.2,
      enabled BOOLEAN DEFAULT TRUE,
      last_synced_at TIMESTAMPTZ,
      last_status TEXT DEFAULT 'pending',
      last_count INTEGER DEFAULT 0,
      last_error TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS platform_settings (
      key TEXT PRIMARY KEY,
      value_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_data_assets (
      id TEXT PRIMARY KEY,
      asset_type TEXT NOT NULL,
      name TEXT NOT NULL,
      source_system TEXT NOT NULL,
      schema_name TEXT DEFAULT '',
      record_count BIGINT DEFAULT 0,
      sensitivity_level TEXT DEFAULT 'L2',
      category TEXT DEFAULT '业务数据',
      owner TEXT DEFAULT 'admin',
      encryption_status TEXT DEFAULT 'encrypted',
      masking_policy TEXT DEFAULT '',
      columns_json JSONB DEFAULT '[]'::jsonb,
      last_scanned_at TIMESTAMPTZ DEFAULT NOW(),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_lineage_edges (
      id TEXT PRIMARY KEY,
      source_asset_id TEXT NOT NULL,
      target_asset_id TEXT NOT NULL,
      transform_type TEXT NOT NULL,
      pipeline_name TEXT NOT NULL,
      sensitivity_propagated TEXT DEFAULT 'L2',
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_classification_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      pattern TEXT NOT NULL,
      target_category TEXT NOT NULL,
      sensitivity_level TEXT NOT NULL,
      enabled BOOLEAN DEFAULT TRUE,
      hit_count INTEGER DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_masking_policies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      algorithm TEXT NOT NULL,
      scope TEXT NOT NULL,
      sample_before TEXT DEFAULT '',
      sample_after TEXT DEFAULT '',
      enabled BOOLEAN DEFAULT TRUE,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_baselines (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      standard TEXT NOT NULL,
      status TEXT NOT NULL,
      detail TEXT DEFAULT '',
      remediation TEXT DEFAULT '',
      checked_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS dsc_risk_events (
      id TEXT PRIMARY KEY,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      asset_name TEXT NOT NULL,
      actor TEXT DEFAULT 'system',
      source_ip TEXT DEFAULT '-',
      detail TEXT DEFAULT '',
      status TEXT DEFAULT 'open',
      occurred_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS policy_mode TEXT DEFAULT 'api_dynamic';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS target_table TEXT DEFAULT '';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS target_column TEXT DEFAULT '';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS kms_key_alias TEXT DEFAULT 'alias/aegisops-master-v1';
    ALTER TABLE dsc_masking_policies ADD COLUMN IF NOT EXISTS api_endpoint TEXT DEFAULT '';

    ALTER TABLE dsc_baselines ADD COLUMN IF NOT EXISTS risk_level TEXT DEFAULT 'medium';
    ALTER TABLE dsc_baselines ADD COLUMN IF NOT EXISTS affected_asset TEXT DEFAULT '';
    ALTER TABLE dsc_baselines ADD COLUMN IF NOT EXISTS check_domain TEXT DEFAULT '数据安全治理';

    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS scenario TEXT DEFAULT 'data_exfiltration';
    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS rule_id TEXT DEFAULT '';
    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS log_source TEXT DEFAULT 'dsc';
    ALTER TABLE dsc_risk_events ADD COLUMN IF NOT EXISTS raw_log TEXT DEFAULT '';

    CREATE TABLE IF NOT EXISTS dsc_audit_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      scenario TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'medium',
      log_source TEXT NOT NULL DEFAULT 'all',
      match_pattern TEXT NOT NULL,
      threshold_count INTEGER NOT NULL DEFAULT 1,
      action TEXT NOT NULL DEFAULT 'alert',
      description TEXT DEFAULT '',
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      hit_count INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS asset_platform_hosts (
      id TEXT PRIMARY KEY,
      hostname TEXT NOT NULL,
      ip_address TEXT DEFAULT '',
      public_ip TEXT DEFAULT '',
      os_name TEXT DEFAULT 'Linux',
      vendor TEXT DEFAULT '',
      region TEXT DEFAULT 'local',
      business_unit TEXT DEFAULT '核心业务线',
      owner TEXT DEFAULT '运维值班',
      source_type TEXT NOT NULL DEFAULT 'manual',
      source_id TEXT DEFAULT '',
      ports TEXT DEFAULT '',
      components_json JSONB DEFAULT '[]'::jsonb,
      status TEXT DEFAULT 'online',
      last_synced_at TIMESTAMPTZ DEFAULT NOW(),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS asset_platform_databases (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      engine TEXT NOT NULL,
      version TEXT DEFAULT '',
      host TEXT NOT NULL,
      port INTEGER NOT NULL,
      business_unit TEXT DEFAULT '数据中心',
      owner TEXT DEFAULT 'DBA团队',
      source_type TEXT NOT NULL DEFAULT 'manual',
      status TEXT DEFAULT 'pending',
      latency_ms INTEGER,
      detected_banner TEXT DEFAULT '',
      tls_enabled BOOLEAN DEFAULT FALSE,
      last_scanned_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS asset_platform_websites (
      id TEXT PRIMARY KEY,
      target TEXT NOT NULL,
      target_type TEXT NOT NULL DEFAULT 'domain',
      root_domain TEXT DEFAULT '',
      protocol TEXT DEFAULT 'https',
      port INTEGER DEFAULT 443,
      resolved_ip TEXT DEFAULT '',
      http_status INTEGER,
      title TEXT DEFAULT '',
      server_header TEXT DEFAULT '',
      tech_stack TEXT DEFAULT '',
      tls_issuer TEXT DEFAULT '',
      business_unit TEXT DEFAULT 'Web业务线',
      owner TEXT DEFAULT '安全运营',
      source_type TEXT NOT NULL DEFAULT 'manual',
      status TEXT DEFAULT 'pending',
      last_scanned_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS asset_platform_integrations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      provider TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      region TEXT DEFAULT '',
      auth_key TEXT DEFAULT '',
      auth_secret_enc TEXT DEFAULT '',
      extra_config_json JSONB DEFAULT '{}'::jsonb,
      enabled BOOLEAN DEFAULT TRUE,
      last_status TEXT DEFAULT 'pending',
      last_message TEXT DEFAULT '',
      synced_count INTEGER DEFAULT 0,
      last_synced_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    INSERT INTO sync_sources (id, name, category, sync_method, source_url, cron_expr, enabled, status, description)
    VALUES
      ('cvelistV5', 'CVEProject / cvelistV5', '官方主库', '静态ZIP/JSON直链', 'https://github.com/CVEProject/cvelistV5', '0 * * * *', TRUE, 'READY', 'CVE官方全量主表（1999年至今），提供CVSS V3/V2评分、CWE分类、厂商与受影响产品'),
      ('osv', 'Google OSV', '开源生态', '静态ZIP/JSON直链', 'https://github.com/google/osv.dev', '0 2 * * *', TRUE, 'READY', 'Google开源漏洞数据库，提供8大主流开源生态精确受影响版本区间与修复版本'),
      ('cisa_kev', 'CISA KEV', '在野利用', '静态JSON直链', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', '0 * * * *', TRUE, 'READY', '美国CISA官方确认的在野已利用高危漏洞目录及修复截止期'),
      ('first_epss', 'FIRST EPSS', '利用概率', '每日CSV.GZ直链', 'https://epss.cyentia.com/epss_scores-current.csv.gz', '0 3 * * *', TRUE, 'READY', 'FIRST.org每日EPSS评分，预测未来30天内漏洞在野利用概率与百分位'),
      ('exploit_db', 'Exploit-DB', '公开利用', '静态CSV直链', 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv', '0 4 * * *', TRUE, 'READY', 'OffSec Exploit-DB经典漏洞利用代码（EDB）索引关联'),
      ('nuclei', 'Nuclei Templates', '检测模板', '静态JSON直链', 'https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json', '0 4 * * *', TRUE, 'READY', 'ProjectDiscovery官方无害化自动化漏洞检测模板索引'),
      ('poc_github', 'PoC-in-GitHub', '公开PoC', 'Git增量同步', 'https://github.com/nomi-sec/PoC-in-GitHub', '0 5 * * *', TRUE, 'READY', 'GitHub公开PoC/EXP仓库按CVE实时汇总映射')
    ON CONFLICT (id) DO NOTHING;
  `);
}

export async function query(text, params) {
  return pool.query(text, params);
}
