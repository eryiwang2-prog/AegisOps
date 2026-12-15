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
  `);
}

export async function query(text, params) {
  return pool.query(text, params);
}
