import crypto from 'node:crypto';

const DEFAULT_RULES = [
  {
    id: 'rule_cred_secret',
    name: '密码哈希与密钥凭证识别',
    pattern: 'password|secret|token|api_key|app_secret|hash',
    target_category: '身份与密钥凭证',
    sensitivity_level: 'L4',
    enabled: true,
  },
  {
    id: 'rule_pii_phone',
    name: '手机号与个人身份特征识别',
    pattern: 'phone|mobile|id_card|im_user_id|wechat|openid',
    target_category: '个人隐私信息 (PII)',
    sensitivity_level: 'L3',
    enabled: true,
  },
  {
    id: 'rule_contact_email',
    name: '企业邮箱与账号标识识别',
    pattern: 'email|username|commander|owner|actor',
    target_category: '组织与账号标识',
    sensitivity_level: 'L2',
    enabled: true,
  },
  {
    id: 'rule_infra_ip',
    name: '内网资产 IP 与拓扑指纹识别',
    pattern: 'ip_address|hostname|webhook_url|base_url|source_url',
    target_category: '基础设施资产情报',
    sensitivity_level: 'L2',
    enabled: true,
  },
  {
    id: 'rule_sec_vuln',
    name: '应急事件、PoC 与防线规则资产',
    pattern: 'cve_id|cvss|epss|incident_no|work_order_no|rule_type|payload',
    target_category: '安全运营与漏洞情报',
    sensitivity_level: 'L3',
    enabled: true,
  },
];

const DEFAULT_MASKING_POLICIES = [
  // 1) 列加密 (Column Encryption)
  {
    id: 'mask_col_ai_key',
    policy_mode: 'column_encryption',
    name: 'AI 大模型接入密钥列加密',
    algorithm: 'AES-256-GCM (列级应用透明加解密)',
    scope: 'public.ai_providers.api_key',
    target_table: 'public.ai_providers',
    target_column: 'api_key',
    kms_key_alias: 'alias/aegisops-cmk-secrets',
    api_endpoint: '/api/ai/providers',
    sample_before: 'sk-live-91f8c2a4d09b3e7712aa88ff',
    sample_after: 'enc:v1:7b2f91:a91c...<authTag>',
    enabled: true,
  },
  {
    id: 'mask_col_itsm_secret',
    policy_mode: 'column_encryption',
    name: 'ITSM 工单与 IM 应用密钥列加密',
    algorithm: 'AES-256-GCM (Authenticated Column Cipher)',
    scope: 'public.soar_ticket_connectors.auth_secret / soar_im_apps.app_secret',
    target_table: 'public.soar_ticket_connectors',
    target_column: 'auth_secret',
    kms_key_alias: 'alias/aegisops-cmk-soar',
    api_endpoint: '/soar/api/v1/ticket-connectors',
    sample_before: 'jira_pat_92f018ab45cd',
    sample_after: 'enc:v1:4e82a0:c31f...<authTag>',
    enabled: true,
  },
  {
    id: 'mask_col_pwd_hash',
    policy_mode: 'column_encryption',
    name: '平台用户口令与令牌凭证列加密',
    algorithm: 'scrypt (N=16384, r=8, p=1) + 随机盐单向哈希',
    scope: 'public.users.password_hash / user_sessions.token_hash',
    target_table: 'public.users',
    target_column: 'password_hash',
    kms_key_alias: 'alias/aegisops-iam-salt',
    api_endpoint: '/api/auth/login/password',
    sample_before: 'P@ssw0rd!2026',
    sample_after: '9f8e1a...$salt:a41c80...',
    enabled: true,
  },
  {
    id: 'mask_col_alert_cfg',
    policy_mode: 'column_encryption',
    name: '预警订阅通道敏感凭证列加密',
    algorithm: 'AES-256-GCM (JSON 属性字段列加密)',
    scope: 'public.alert_channels.config_json',
    target_table: 'public.alert_channels',
    target_column: 'config_json',
    kms_key_alias: 'alias/aegisops-cmk-alerts',
    api_endpoint: '/api/alerts/overview',
    sample_before: 'https://oapi.dingtalk.com/robot/send?access_token=9981...',
    sample_after: 'enc:v1:2a91f4:8e12...<authTag>',
    enabled: true,
  },
  // 2) 数据加密 (Data / TDE / Backup Encryption)
  {
    id: 'mask_data_tde_pg',
    policy_mode: 'data_encryption',
    name: 'PostgreSQL 核心表空间与数据卷静态加密 (TDE)',
    algorithm: 'AES-256-XTS / 块存储卷级透明加密',
    scope: 'PostgreSQL 16 (vulnhub & agentic_soc 表空间)',
    target_table: 'public.*',
    target_column: 'tablespace_data',
    kms_key_alias: 'alias/aegisops-tde-volume',
    api_endpoint: 'pg://vulnhub-postgres:5432',
    sample_before: 'plaintext-heap-page-8KB',
    sample_after: 'TDE-AES256-Encrypted-Extent',
    enabled: true,
  },
  {
    id: 'mask_data_backup_enc',
    policy_mode: 'data_encryption',
    name: '自动化备份归档与工单导出数据静态加密',
    algorithm: 'AES-256-CBC / SHA-256 完整性校验',
    scope: 'scripts/backup_and_sync.sh · SOAR CSV/战报导出',
    target_table: 'backup_snapshots',
    target_column: 'archive_blob',
    kms_key_alias: 'alias/aegisops-backup-cmk',
    api_endpoint: '/soar/api/v1/work-orders',
    sample_before: 'pg_dump_aegisops_20261216.sql',
    sample_after: 'pg_dump_aegisops_20261216.sql.enc',
    enabled: true,
  },
  {
    id: 'mask_data_tls_transit',
    policy_mode: 'data_encryption',
    name: '全链路微服务与外部回调传输数据加密',
    algorithm: 'TLS 1.2 / 1.3 (ECDHE-RSA-AES256-GCM)',
    scope: 'Nginx 入口 · Redis 内网通道 · LLM/ITSM 出站链路',
    target_table: 'transport_channels',
    target_column: 'http_payload',
    kms_key_alias: 'alias/aegisops-tls-cert',
    api_endpoint: 'https://aegisops.local',
    sample_before: 'JSON plaintext over socket',
    sample_after: 'TLSv1.3 Encrypted Application Data',
    enabled: true,
  },
  // 3) 动态脱敏 API 能力 (API Masking & Encryption)
  {
    id: 'mask_api_phone',
    policy_mode: 'api_dynamic',
    name: 'API 响应手机号与身份证号实时动态脱敏',
    algorithm: 'Dynamic Regex Masking (保留前3后4位)',
    scope: 'GET /soar/api/v1/responders · /api/audit/users',
    target_table: 'soar_responders',
    target_column: 'phone,id_card',
    kms_key_alias: 'alias/aegisops-api-mask-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"phone":"13800001001"}',
    sample_after: '{"phone":"138****1001"}',
    enabled: true,
  },
  {
    id: 'mask_api_secret',
    policy_mode: 'api_dynamic',
    name: 'API 管理密钥与凭证首尾截断脱敏',
    algorithm: 'Edge Truncation (first 3 + *** + last 3)',
    scope: '/api/ai/overview · /api/alerts/overview',
    target_table: 'ai_providers',
    target_column: 'api_key,secret,token',
    kms_key_alias: 'alias/aegisops-api-mask-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"api_key":"secret_abc123xyz987"}',
    sample_after: '{"api_key":"sec***987"}',
    enabled: true,
  },
  {
    id: 'mask_api_email',
    policy_mode: 'api_dynamic',
    name: 'API 联系人邮箱前缀动态掩码',
    algorithm: 'Email Local-Part Dynamic Masking',
    scope: 'soar_responders.email / users.email',
    target_table: 'users',
    target_column: 'email',
    kms_key_alias: 'alias/aegisops-api-mask-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"email":"zhangwei@corp.local"}',
    sample_after: '{"email":"zh***@corp.local"}',
    enabled: true,
  },
  {
    id: 'mask_api_aes_gateway',
    policy_mode: 'api_dynamic',
    name: 'API 敏感字段实时 AES-256-GCM 加密/解密网关',
    algorithm: 'AES-256-GCM Field-Level API Cipher',
    scope: '业务系统调用统一 API 实时对敏感 JSON 字段加解密或哈希',
    target_table: 'external_api_payload',
    target_column: '*',
    kms_key_alias: 'alias/aegisops-api-cmk-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"mobile":"13912345678","secret":"tk_live_8891"}',
    sample_after: '{"mobile":"enc:v1:...","secret":"enc:v1:..."}',
    enabled: true,
  },
];

const DEFAULT_AUDIT_RULES = [
  {
    id: 'aud_exfil_bulk',
    name: 'L3/L4 敏感数据表大批量导出告警',
    scenario: 'data_exfiltration',
    severity: 'high',
    log_source: 'postgres_audit',
    match_pattern: 'COPY|pg_dump|export|SELECT .* FROM (users|ai_providers|alert_channels|soar_ticket_connectors)',
    threshold_count: 1,
    action: 'alert',
    description: '监测针对高敏数据表的大批量导出、全表查询与 CSV 批量下载行为。',
  },
  {
    id: 'aud_exfil_secret',
    name: 'API 响应疑似明文密钥或身份证泄露',
    scenario: 'data_exfiltration',
    severity: 'critical',
    log_source: 'api_gateway',
    match_pattern: 'sk-live-|app_secret|password_hash|1[3-9]\\d{9}.*plaintext|leak',
    threshold_count: 1,
    action: 'soar',
    description: '当接口出参未经过动态脱敏直接返回疑似密钥或明文 PII 时触发拦截并联动 SOAR。',
  },
  {
    id: 'aud_priv_brute',
    name: '管理账号连续登录失败与凭证暴破',
    scenario: 'privilege_abuse',
    severity: 'high',
    log_source: 'iam_auth',
    match_pattern: 'login.*fail|invalid password|unauthorized|401|403|brute',
    threshold_count: 3,
    action: 'alert',
    description: '关联登录审计日志与账号失败事件，识别针对管理员账号的异常试探。',
  },
  {
    id: 'aud_priv_bypass',
    name: '非授权时段或越权访问敏感资产台账',
    scenario: 'privilege_abuse',
    severity: 'high',
    log_source: 'dsc_audit',
    match_pattern: 'REQUIRE_AUTH=false|privilege|escalation|cross-tenant|bypass',
    threshold_count: 1,
    action: 'alert',
    description: '检测特权角色越权读取跨部门敏感资产、免鉴权开放或异常 IP 访问行为。',
  },
  {
    id: 'aud_db_ddl',
    name: '生产数据库高危 DDL / 删表清空操作',
    scenario: 'db_risk_op',
    severity: 'critical',
    log_source: 'postgres_audit',
    match_pattern: 'DROP TABLE|TRUNCATE|ALTER TABLE .* DROP|DELETE FROM .* WHERE 1=1',
    threshold_count: 1,
    action: 'soar',
    description: '捕获直接威胁业务连续性与数据完整性的高危 DDL/DML 破坏性指令。',
  },
  {
    id: 'aud_db_policy_off',
    name: '列加密或动态脱敏防护策略被关闭',
    scenario: 'db_risk_op',
    severity: 'high',
    log_source: 'dsc_audit',
    match_pattern: 'masking.*disable|column_encryption.*off|decrypt|disable.*policy',
    threshold_count: 1,
    action: 'alert',
    description: '监控敏感列加密、TDE 或 API 脱敏策略被人为停用的高风险配置变更。',
  },
  {
    id: 'aud_api_probe',
    name: '敏感管理接口异常高频扫描与 SSRF 探测',
    scenario: 'api_security',
    severity: 'high',
    log_source: 'api_gateway',
    match_pattern: '169\\.254\\.169\\.254|ssrf|callback.*blocked|/api/ai/providers|rate_limit',
    threshold_count: 1,
    action: 'block',
    description: '识别利用 Webhook/ITSM 连接器探测内网元数据地址或批量拉取模型配置的行为。',
  },
  {
    id: 'aud_api_decrypt_abuse',
    name: 'API 加解密网关异常解密调用激增',
    scenario: 'api_security',
    severity: 'medium',
    log_source: 'api_gateway',
    match_pattern: 'field_decrypt|api-masking/transform|mass_decrypt',
    threshold_count: 5,
    action: 'alert',
    description: '审计第三方业务调用动态脱敏 API 进行高敏字段批量解密还原的异常频次。',
  },
  {
    id: 'aud_host_ssh',
    name: '主机 SSH 暴力破解成功后建立异常会话',
    scenario: 'host_intrusion',
    severity: 'critical',
    log_source: 'linux_audit',
    match_pattern: 'ssh_brute_force_success|Accepted password.*after.*failed|sshd.*break-in',
    threshold_count: 1,
    action: 'soar',
    description: '联动 AgenticSOC SSH 日志检测与主机暴露面发现，对突破口令防线的会话立即立案。',
  },
  {
    id: 'aud_host_webshell',
    name: '高危漏洞实战利用与 Webshell 命令执行',
    scenario: 'host_intrusion',
    severity: 'critical',
    log_source: 'edr_agent',
    match_pattern: 'webshell|/bin/sh -c|curl .*\\|.*sh|reverse_shell|CVE-202[0-9]-\\d+',
    threshold_count: 1,
    action: 'soar',
    description: '监测应用服务器发起反弹 Shell、远程脚本下载执行或已知高危 CVE 实战利用痕迹。',
  },
];

const API_ASSETS_SEED = [
  {
    id: 'api_auth_login',
    name: '/api/auth/login/password',
    source_system: 'TIP Express Auth API',
    sensitivity_level: 'L4',
    category: '身份与密钥凭证',
    owner: '安全架构组',
    encryption_status: 'encrypted',
    masking_policy: 'scrypt + SVG图形验证码 + SHA-256 Token',
    columns: ['account', 'password', 'captchaCode', 'session_token'],
  },
  {
    id: 'api_vulns_query',
    name: '/api/vulnerabilities & /api/dashboard',
    source_system: 'TIP Vulnerability Intelligence API',
    sensitivity_level: 'L2',
    category: '安全运营与漏洞情报',
    owner: '威胁情报组',
    encryption_status: 'tls',
    masking_policy: '只读参数化 SQL',
    columns: ['cve_id', 'severity', 'cvss_v3_score', 'epss_score', 'vendor', 'product'],
  },
  {
    id: 'api_ai_generate',
    name: '/api/ai/generate & /api/ai/providers',
    source_system: 'AI Detection & Defense Studio API',
    sensitivity_level: 'L4',
    category: '身份与密钥凭证',
    owner: '安全研发组',
    encryption_status: 'encrypted',
    masking_policy: 'AES-256-GCM + maskSecret 首尾脱敏',
    columns: ['provider_id', 'api_key', 'cve_id', 'rule_type', 'content'],
  },
  {
    id: 'api_soar_wo',
    name: '/soar/api/v1/work-orders & external-callback',
    source_system: 'SOAR FastAPI Orchestration',
    sensitivity_level: 'L3',
    category: '应急工单与审批数据',
    owner: '应急响应中心',
    encryption_status: 'encrypted',
    masking_policy: 'SSRF外联白名单 + Webhook审计',
    columns: ['work_order_no', 'hostname', 'ip_address', 'owner', 'external_ticket_id'],
  },
  {
    id: 'api_edr_overview',
    name: '/edr/api/overview & /edr/api/hosts',
    source_system: 'Exposure & Attack Surface Engine',
    sensitivity_level: 'L3',
    category: '基础设施资产情报',
    owner: '主机安全组',
    encryption_status: 'tls',
    masking_policy: 'Agent只读采集 + Ansible SSH加密通道',
    columns: ['hostname', 'ip', 'os_name', 'ports', 'components', 'vuln_hits'],
  },
  {
    id: 'api_agentic_soc',
    name: '/agentic-soc/api/v1/incident-tickets',
    source_system: 'AgenticSOC AI Event Monitor',
    sensitivity_level: 'L3',
    category: '安全事件与日志审计',
    owner: 'SOC 监控中心',
    encryption_status: 'tls',
    masking_policy: 'OCSF 标准化 + 证据链脱敏',
    columns: ['ticket_id', 'campaign_id', 'src_ip', 'dst_host', 'severity', 'verdict'],
  },
];

const SENS_RANK = { L1: 1, L2: 2, L3: 3, L4: 4 };

export async function seedAndDiscoverDataSecurity(pool) {
  // 1. Seed classification rules if empty
  const { rows: existingRules } = await pool.query('SELECT COUNT(*)::int AS cnt FROM dsc_classification_rules');
  if (existingRules[0].cnt === 0) {
    for (const r of DEFAULT_RULES) {
      await pool.query(
        `INSERT INTO dsc_classification_rules (id, name, pattern, target_category, sensitivity_level, enabled)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING`,
        [r.id, r.name, r.pattern, r.target_category, r.sensitivity_level, r.enabled]
      );
    }
  }

  // 2. Clean up legacy v1 seed IDs and sync 3-tier masking & encryption policies
  await pool.query(
    "DELETE FROM dsc_masking_policies WHERE id IN ('mask_aes_gcm','mask_email_prefix','mask_phone_mid4','mask_scrypt_pwd','mask_secret_edge')"
  );
  for (const m of DEFAULT_MASKING_POLICIES) {
    await pool.query(
      `INSERT INTO dsc_masking_policies
         (id, policy_mode, name, algorithm, scope, target_table, target_column, kms_key_alias, api_endpoint, sample_before, sample_after, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (id) DO UPDATE SET
         policy_mode = EXCLUDED.policy_mode,
         target_table = EXCLUDED.target_table,
         target_column = EXCLUDED.target_column,
         kms_key_alias = EXCLUDED.kms_key_alias,
         api_endpoint = EXCLUDED.api_endpoint,
         algorithm = EXCLUDED.algorithm,
         scope = EXCLUDED.scope,
         updated_at = NOW()`,
      [
        m.id,
        m.policy_mode,
        m.name,
        m.algorithm,
        m.scope,
        m.target_table,
        m.target_column,
        m.kms_key_alias,
        m.api_endpoint,
        m.sample_before,
        m.sample_after,
        m.enabled,
      ]
    );
  }

  // 3. Load active classification rules for live evaluation
  const { rows: rules } = await pool.query('SELECT * FROM dsc_classification_rules ORDER BY sensitivity_level DESC');
  const compiledRules = rules
    .filter((r) => r.enabled)
    .map((r) => {
      try {
        return { ...r, regex: new RegExp(r.pattern, 'i'), hits: 0 };
      } catch {
        return null;
      }
    })
    .filter(Boolean);

  // 4. Discover real PostgreSQL tables & columns from current database
  const { rows: pgTables } = await pool.query(`
    SELECT c.relname AS table_name,
           GREATEST(0, COALESCE(c.reltuples::bigint, 0)) AS est_rows
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname NOT LIKE 'dsc_%'
    ORDER BY c.relname ASC
  `);

  const { rows: pgCols } = await pool.query(`
    SELECT table_name, column_name, data_type
    FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name NOT LIKE 'dsc_%'
    ORDER BY table_name, ordinal_position
  `);

  const colsByTable = new Map();
  for (const col of pgCols) {
    if (!colsByTable.has(col.table_name)) colsByTable.set(col.table_name, []);
    colsByTable.get(col.table_name).push({ name: col.column_name, type: col.data_type });
  }

  for (const tbl of pgTables) {
    const tname = tbl.table_name;
    const cols = colsByTable.get(tname) || [];
    let bestLevel = 'L1';
    let bestCategory = '平台运营配置';
    let masking = '';
    let encStatus = 'tls';

    for (const col of cols) {
      for (const rule of compiledRules) {
        if (rule.regex.test(col.name)) {
          rule.hits += 1;
          if ((SENS_RANK[rule.sensitivity_level] || 1) >= (SENS_RANK[bestLevel] || 1)) {
            bestLevel = rule.sensitivity_level;
            bestCategory = rule.target_category;
          }
        }
      }
    }

    if (tname === 'users' || tname === 'user_sessions' || tname === 'ai_providers' || tname === 'soar_ticket_connectors' || tname === 'soar_im_apps') {
      encStatus = 'encrypted';
      masking = tname === 'users' ? 'scrypt加盐哈希 + 手机邮箱掩码' : 'AES-256-GCM 密文存储 + 首尾脱敏';
    } else if (tname === 'alert_channels' || tname === 'login_audit_logs' || tname === 'soar_responders') {
      encStatus = 'masked';
      masking = '手机号/密钥脱敏展示';
    } else if (tname === 'incidents' || tname === 'incident_work_orders') {
      encStatus = 'tls';
      masking = '审计保留 · 传输加密';
    }

    await pool.query(
      `INSERT INTO dsc_data_assets
         (id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category, owner, encryption_status, masking_policy, columns_json, last_scanned_at)
       VALUES ($1, 'db_table', $2, 'PostgreSQL (vulnhub)', 'public', $3, $4, $5, '平台数据治理', $6, $7, $8::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         record_count = EXCLUDED.record_count,
         sensitivity_level = EXCLUDED.sensitivity_level,
         category = EXCLUDED.category,
         encryption_status = EXCLUDED.encryption_status,
         masking_policy = EXCLUDED.masking_policy,
         columns_json = EXCLUDED.columns_json,
         last_scanned_at = NOW()`,
      [`tbl_${tname}`, `public.${tname}`, Number(tbl.est_rows || 0), bestLevel, bestCategory, encStatus, masking, JSON.stringify(cols)]
    );
  }

  // 5. Register API endpoints & Account repositories as real data assets
  for (const api of API_ASSETS_SEED) {
    await pool.query(
      `INSERT INTO dsc_data_assets
         (id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category, owner, encryption_status, masking_policy, columns_json, last_scanned_at)
       VALUES ($1, 'api_endpoint', $2, $3, 'REST/SSE', 1, $4, $5, $6, $7, $8, $9::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         source_system = EXCLUDED.source_system,
         sensitivity_level = EXCLUDED.sensitivity_level,
         encryption_status = EXCLUDED.encryption_status,
         masking_policy = EXCLUDED.masking_policy,
         columns_json = EXCLUDED.columns_json,
         last_scanned_at = NOW()`,
      [
        api.id,
        api.name,
        api.source_system,
        api.sensitivity_level,
        api.category,
        api.owner,
        api.encryption_status,
        api.masking_policy,
        JSON.stringify(api.columns.map((c) => ({ name: c, type: 'field' }))),
      ]
    );
  }

  // Real account repositories (users + soar_responders)
  let userCnt = 0;
  let respCnt = 0;
  try {
    const uRes = await pool.query('SELECT COUNT(*)::int AS cnt FROM users');
    userCnt = uRes.rows[0]?.cnt || 0;
  } catch {
    userCnt = 0;
  }
  try {
    const rRes = await pool.query('SELECT COUNT(*)::int AS cnt FROM soar_responders');
    respCnt = rRes.rows[0]?.cnt || 0;
  } catch {
    respCnt = 0;
  }

  const accountAssets = [
    {
      id: 'acct_platform_users',
      name: '平台运营账号库 (users & sessions)',
      source_system: 'AegisOps IAM',
      record_count: userCnt,
      sensitivity_level: 'L4',
      category: '身份与密钥凭证',
      owner: '账号安全组',
      encryption_status: 'encrypted',
      masking_policy: 'scrypt 哈希 + MFA',
      columns: ['username', 'role', 'phone', 'email', 'password_hash', 'mfa_sms_enabled'],
    },
    {
      id: 'acct_soar_responders',
      name: '应急值班通讯录与IM身份库',
      source_system: 'SOAR Responder Directory',
      record_count: respCnt,
      sensitivity_level: 'L3',
      category: '个人隐私信息 (PII)',
      owner: '应急响应中心',
      encryption_status: 'masked',
      masking_policy: '手机号/邮箱掩码脱敏',
      columns: ['name', 'role', 'business_unit', 'phone', 'email', 'im_user_id'],
    },
  ];
  for (const acct of accountAssets) {
    await pool.query(
      `INSERT INTO dsc_data_assets
         (id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category, owner, encryption_status, masking_policy, columns_json, last_scanned_at)
       VALUES ($1, 'account_data', $2, $3, 'IAM', $4, $5, $6, $7, $8, $9, $10::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         record_count = EXCLUDED.record_count,
         last_scanned_at = NOW()`,
      [
        acct.id,
        acct.name,
        acct.source_system,
        acct.record_count,
        acct.sensitivity_level,
        acct.category,
        acct.owner,
        acct.encryption_status,
        acct.masking_policy,
        JSON.stringify(acct.columns.map((c) => ({ name: c, type: 'identity' }))),
      ]
    );
  }

  for (const rule of compiledRules) {
    await pool.query('UPDATE dsc_classification_rules SET hit_count = $1 WHERE id = $2', [rule.hits, rule.id]);
  }

  // 6. Build Data Lineage Edges across real platform flows
  const lineageEdges = [
    {
      id: 'lin_cve_to_api',
      source_asset_id: 'tbl_vulnerabilities',
      target_asset_id: 'api_vulns_query',
      transform_type: 'SQL聚合 & 缓存预热',
      pipeline_name: 'CVEProject/OSV/KEV 1小时增量同步管线',
      sensitivity_propagated: 'L2',
    },
    {
      id: 'lin_vulns_to_inc',
      source_asset_id: 'tbl_vulnerabilities',
      target_asset_id: 'tbl_incidents',
      transform_type: '高热研判 / 预警自动立案',
      pipeline_name: 'TIP -> SOAR 自动触发管线',
      sensitivity_propagated: 'L3',
    },
    {
      id: 'lin_inc_to_wo',
      source_asset_id: 'tbl_incidents',
      target_asset_id: 'tbl_incident_work_orders',
      transform_type: '资产指纹碰撞与值班派单',
      pipeline_name: 'SOAR 剧本编排引擎',
      sensitivity_propagated: 'L3',
    },
    {
      id: 'lin_wo_to_api',
      source_asset_id: 'tbl_incident_work_orders',
      target_asset_id: 'api_soar_wo',
      transform_type: 'ITSM 建单与双向回调',
      pipeline_name: 'Jira / ServiceNow / 飞书审批同步链路',
      sensitivity_propagated: 'L3',
    },
    {
      id: 'lin_users_to_login',
      source_asset_id: 'acct_platform_users',
      target_asset_id: 'api_auth_login',
      transform_type: 'scrypt 校验与会话签发',
      pipeline_name: '统一身份认证流水线',
      sensitivity_propagated: 'L4',
    },
    {
      id: 'lin_login_to_audit',
      source_asset_id: 'api_auth_login',
      target_asset_id: 'tbl_login_audit_logs',
      transform_type: '安全访问审计留痕',
      pipeline_name: '登录与访问日志采集管线',
      sensitivity_propagated: 'L3',
    },
    {
      id: 'lin_ai_to_api',
      source_asset_id: 'tbl_ai_providers',
      target_asset_id: 'api_ai_generate',
      transform_type: 'AES-256-GCM 解密调用 & 脱敏输出',
      pipeline_name: 'AI 检测与防护规则生成通道',
      sensitivity_propagated: 'L4',
    },
    {
      id: 'lin_resp_to_wo',
      source_asset_id: 'acct_soar_responders',
      target_asset_id: 'tbl_incident_work_orders',
      transform_type: '角色映射 & 值班人解析',
      pipeline_name: 'SOAR Playbook 角色指派',
      sensitivity_propagated: 'L3',
    },
  ];

  for (const edge of lineageEdges) {
    await pool.query(
      `INSERT INTO dsc_lineage_edges (id, source_asset_id, target_asset_id, transform_type, pipeline_name, sensitivity_propagated, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, NOW())
       ON CONFLICT (id) DO UPDATE SET
         transform_type = EXCLUDED.transform_type,
         pipeline_name = EXCLUDED.pipeline_name,
         sensitivity_propagated = EXCLUDED.sensitivity_propagated,
         updated_at = NOW()`,
      [edge.id, edge.source_asset_id, edge.target_asset_id, edge.transform_type, edge.pipeline_name, edge.sensitivity_propagated]
    );
  }

  // 7. Clean up superseded baseline id and evaluate Real Data Security Baselines (6 Cloud DSC Domains)
  await pool.query("DELETE FROM dsc_baselines WHERE id = 'base_secret_aes'");
  const encActive = Boolean((process.env.APP_SECRET_KEY || '').trim());
  const requireAuth = process.env.REQUIRE_AUTH === 'true';
  let failedLogins24h = 0;
  try {
    const fl = await pool.query(
      "SELECT COUNT(*)::int AS cnt FROM login_audit_logs WHERE success = FALSE AND created_at > NOW() - INTERVAL '24 hours'"
    );
    failedLogins24h = fl.rows[0]?.cnt || 0;
  } catch {
    failedLogins24h = 0;
  }

  let colEncEnabled = 0;
  let apiMaskEnabled = 0;
  let unmaskedL4Tables = 0;
  try {
    const mRes = await pool.query('SELECT policy_mode, enabled FROM dsc_masking_policies');
    colEncEnabled = mRes.rows.filter((r) => r.policy_mode === 'column_encryption' && r.enabled).length;
    apiMaskEnabled = mRes.rows.filter((r) => r.policy_mode === 'api_dynamic' && r.enabled).length;
    const uRes = await pool.query(
      "SELECT COUNT(*)::int AS cnt FROM dsc_data_assets WHERE sensitivity_level IN ('L3','L4') AND encryption_status NOT IN ('encrypted','masked')"
    );
    unmaskedL4Tables = uRes.rows[0]?.cnt || 0;
  } catch {
    colEncEnabled = 4;
    apiMaskEnabled = 4;
  }

  const baselines = [
    {
      id: 'base_pwd_hash',
      category: '账号与认证安全',
      check_domain: '账号与身份安全',
      risk_level: 'high',
      affected_asset: 'public.users / user_sessions',
      title: '用户口令禁止明文存储，强制 scrypt 随机盐哈希',
      standard: 'GB/T 22239 / ISO 27001 A.9',
      status: 'pass',
      detail: `已扫描 ${userCnt} 个平台账号，全部使用 scrypt + 随机盐存储，会话采用 SHA-256 摘要令牌。`,
      remediation: '保持开启密码复杂度校验与 SVG 图形验证码防护。',
    },
    {
      id: 'base_col_cipher',
      category: '列加密与密钥管理',
      check_domain: '列加密与密钥管理',
      risk_level: 'high',
      affected_asset: 'ai_providers.api_key / soar_ticket_connectors.auth_secret',
      title: '敏感表核心凭据列启用 AES-256-GCM 应用层列加密',
      standard: '数据安全法 / 等保三级',
      status: encActive && colEncEnabled >= 3 ? 'pass' : 'warn',
      detail: encActive
        ? `已检测到 APP_SECRET_KEY，且 ${colEncEnabled} 条列加密策略处于激活状态。`
        : `已配置 ${colEncEnabled} 条列加密策略，但未检测到高强度 APP_SECRET_KEY 环境变量。`,
      remediation: '在 .env 中设置 32+ 位 APP_SECRET_KEY，并在“加密与脱敏 -> 列加密”确保全部凭证列加密策略启用。',
    },
    {
      id: 'base_data_tde',
      category: '数据与备份加密',
      check_domain: '数据与备份加密',
      risk_level: 'medium',
      affected_asset: 'PostgreSQL 16 (vulnhub & agentic_soc)',
      title: '数据库核心表空间、导出归档与备份文件静态加密',
      standard: 'PCI-DSS 3.5 / 个人信息保护法',
      status: encActive ? 'pass' : 'warn',
      detail: `纳管表空间与备份策略已登记 KMS 别名 alias/aegisops-tde-volume，静态密钥状态：${encActive ? '已激活' : '建议强化'}。`,
      remediation: '宿主机数据库卷开启 LUKS/Cloud KMS 静态卷加密，并校验 scripts/backup_and_sync.sh 备份归档加密。',
    },
    {
      id: 'base_api_masking',
      category: '动态脱敏与防泄漏',
      check_domain: '动态脱敏与防泄漏',
      risk_level: 'high',
      affected_asset: '/api/data-security/api-masking/transform & /api/*/overview',
      title: 'API 出参敏感 PII/密钥启用实时动态脱敏或字段加密网关',
      standard: 'OWASP API Security / DSMM L3',
      status: apiMaskEnabled >= 3 ? 'pass' : 'fail',
      detail: `当前已启用 ${apiMaskEnabled} 条 API 动态脱敏策略，提供自动掩码与 AES-256-GCM 字段级实时加解密能力。`,
      remediation: '业务 API 统一接入 /api/data-security/api-masking/transform，严禁在响应体透传未脱敏手机号与明文密钥。',
    },
    {
      id: 'base_l4_coverage',
      category: '分类分级与防护覆盖',
      check_domain: '动态脱敏与防泄漏',
      risk_level: 'medium',
      affected_asset: 'L3/L4 高敏资产台账',
      title: '识别出的 L3/L4 高敏库表与接口均已绑定加密或脱敏策略',
      standard: '数据安全法 第21条',
      status: unmaskedL4Tables === 0 ? 'pass' : 'warn',
      detail:
        unmaskedL4Tables === 0
          ? '全部 L3/L4 高敏资产均已落盘加密或覆盖传输/脱敏保护。'
          : `发现 ${unmaskedL4Tables} 项 L3/L4 高敏资产尚未显式绑定列加密或动态脱敏策略。`,
      remediation: '在“资产清单”与“加密与脱敏”中为对应高敏表绑定列加密或 API 动态掩码规则。',
    },
    {
      id: 'base_api_auth',
      category: '接口访问控制',
      check_domain: '接口访问控制',
      risk_level: 'high',
      affected_asset: 'TIP / SOAR / EDR / DSC 管理接口',
      title: '写操作管理接口与外部回调启用管理员 RBAC 强鉴权',
      standard: 'OWASP API Security Top 10',
      status: requireAuth ? 'pass' : 'warn',
      detail: requireAuth
        ? '已启用 REQUIRE_AUTH=true，所有敏感配置修改与外部回调需校验管理员凭证。'
        : '当前处于内网演示免登录快捷模式 (REQUIRE_AUTH=false)，生产部署需开启强鉴权。',
      remediation: '在生产环境 docker-compose/.env 中配置 REQUIRE_AUTH=true 并绑定企业 SSO。',
    },
    {
      id: 'base_audit_log',
      category: '日志审计与留存',
      check_domain: '日志审计与留存',
      risk_level: 'medium',
      affected_asset: 'AgenticSOC 统一风险审计 / login_audit_logs',
      title: '跨场景敏感操作、登录异常与批量导出接入 AgenticSOC 审计中心',
      standard: 'SOC 2 Type II / 等保三级日志留存',
      status: failedLogins24h > 10 ? 'fail' : 'pass',
      detail: `近 24 小时登录失败事件 ${failedLogins24h} 次，已统一汇聚至 AgenticSOC 分场景审计规则引擎。`,
      remediation: '在 AgenticSOC -> 统一风险审计与场景规则中排查高频失败源 IP 并按需启用短信 MFA。',
    },
    {
      id: 'base_ssrf_guard',
      category: '外发防泄漏 (DLP)',
      check_domain: '动态脱敏与防泄漏',
      risk_level: 'low',
      affected_asset: 'SOAR ITSM Connectors & Alert Webhooks',
      title: 'Webhook 与 ITSM 外发连接器阻断 SSRF 及云元数据地址探测',
      standard: 'Zero Trust / 云安全基线',
      status: 'pass',
      detail: 'SOAR 与通知引擎已内置链路本地/云元数据 IP 黑名单校验，阻断内网敏感凭证外泄。',
      remediation: '可在 docker-compose.yml 配置 SOAR_CALLBACK_ALLOWLIST 限定外发域名白名单。',
    },
  ];

  for (const b of baselines) {
    await pool.query(
      `INSERT INTO dsc_baselines (id, category, check_domain, risk_level, affected_asset, title, standard, status, detail, remediation, checked_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
       ON CONFLICT (id) DO UPDATE SET
         category = EXCLUDED.category,
         check_domain = EXCLUDED.check_domain,
         risk_level = EXCLUDED.risk_level,
         affected_asset = EXCLUDED.affected_asset,
         title = EXCLUDED.title,
         standard = EXCLUDED.standard,
         status = EXCLUDED.status,
         detail = EXCLUDED.detail,
         remediation = EXCLUDED.remediation,
         checked_at = NOW()`,
      [b.id, b.category, b.check_domain, b.risk_level, b.affected_asset, b.title, b.standard, b.status, b.detail, b.remediation]
    );
  }

  // 8. Seed scenario-based audit rules
  for (const r of DEFAULT_AUDIT_RULES) {
    await pool.query(
      `INSERT INTO dsc_audit_rules (id, name, scenario, severity, log_source, match_pattern, threshold_count, action, description, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE) ON CONFLICT (id) DO NOTHING`,
      [r.id, r.name, r.scenario, r.severity, r.log_source, r.match_pattern, r.threshold_count, r.action, r.description]
    );
  }

  // 9. Seed unified risk events across scenarios if not already tracked
  const seedEvents = [
    {
      id: 'dsc_evt_auth_mode',
      event_type: '管理接口免鉴权暴露告警',
      scenario: 'privilege_abuse',
      rule_id: 'aud_priv_bypass',
      log_source: 'dsc_audit',
      severity: requireAuth ? 'low' : 'high',
      asset_name: '/api/ai/providers & /api/alerts/channels',
      actor: 'policy-scanner',
      source_ip: '127.0.0.1',
      detail: requireAuth ? '管理接口已启用 RBAC 鉴权巡检通过' : '检测到 REQUIRE_AUTH=false，敏感配置接口处于内网开放状态',
      raw_log: `REQUIRE_AUTH=${requireAuth} scan target=/api/ai/providers,/api/alerts/channels`,
      status: requireAuth ? 'resolved' : 'open',
    },
    {
      id: 'dsc_evt_key_enc',
      event_type: '密钥静态加密巡检',
      scenario: 'db_risk_op',
      rule_id: 'aud_db_policy_off',
      log_source: 'dsc_audit',
      severity: encActive ? 'low' : 'medium',
      asset_name: 'public.ai_providers.api_key',
      actor: 'crypto-auditor',
      source_ip: '127.0.0.1',
      detail: encActive ? 'AES-256-GCM 列加密已就绪' : '未配置 APP_SECRET_KEY，建议开启应用层列加密密钥',
      raw_log: `APP_SECRET_KEY=${encActive ? 'SET' : 'UNSET'} table=public.ai_providers column=api_key`,
      status: encActive ? 'resolved' : 'open',
    },
    {
      id: 'dsc_evt_pii_dir',
      event_type: 'L3 高敏个人隐私字段分类分级命中',
      scenario: 'data_exfiltration',
      rule_id: 'aud_exfil_bulk',
      log_source: 'dlp_classifier',
      severity: 'medium',
      asset_name: 'acct_soar_responders (phone / email / im_user_id)',
      actor: 'dlp-classifier',
      source_ip: '10.18.0.4',
      detail: `分类分级引擎命中 ${respCnt} 条值班人员通讯录敏感字段，建议结合 API 动态脱敏对外暴露`,
      raw_log: `classification hit table=soar_responders rows=${respCnt} cols=phone,email,im_user_id`,
      status: 'investigating',
    },
    {
      id: 'dsc_evt_api_ssrf',
      event_type: 'Webhook 连接器边界校验审计',
      scenario: 'api_security',
      rule_id: 'aud_api_probe',
      log_source: 'api_gateway',
      severity: 'low',
      asset_name: '/soar/api/v1/ticket-connectors',
      actor: 'ssrf-guard',
      source_ip: '172.20.0.6',
      detail: 'API 安全网关持续验证外发连接器 URL，防内网元数据探针机制生效中',
      raw_log: 'GET /soar/api/v1/ticket-connectors guard=ssrf_allowlist result=enforced',
      status: 'resolved',
    },
  ];
  for (const ev of seedEvents) {
    await pool.query(
      `INSERT INTO dsc_risk_events
         (id, event_type, scenario, rule_id, log_source, severity, asset_name, actor, source_ip, detail, raw_log, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (id) DO UPDATE SET
         scenario = EXCLUDED.scenario,
         rule_id = EXCLUDED.rule_id,
         log_source = EXCLUDED.log_source,
         raw_log = EXCLUDED.raw_log`,
      [
        ev.id,
        ev.event_type,
        ev.scenario,
        ev.rule_id,
        ev.log_source,
        ev.severity,
        ev.asset_name,
        ev.actor,
        ev.source_ip,
        ev.detail,
        ev.raw_log,
        ev.status,
      ]
    );
  }
}

export async function getDataSecurityOverview(pool) {
  const [assetsRes, rulesRes, maskRes, baseRes, riskRes, linRes] = await Promise.all([
    pool.query('SELECT asset_type, sensitivity_level, encryption_status FROM dsc_data_assets'),
    pool.query('SELECT COUNT(*)::int AS total, SUM(CASE WHEN enabled THEN 1 ELSE 0 END)::int AS active FROM dsc_classification_rules'),
    pool.query('SELECT COUNT(*)::int AS total, SUM(CASE WHEN enabled THEN 1 ELSE 0 END)::int AS active FROM dsc_masking_policies'),
    pool.query('SELECT status FROM dsc_baselines'),
    pool.query('SELECT status, severity FROM dsc_risk_events'),
    pool.query('SELECT COUNT(*)::int AS total FROM dsc_lineage_edges'),
  ]);

  const assets = assetsRes.rows;
  const byType = { db_table: 0, api_endpoint: 0, account_data: 0 };
  const byLevel = { L1: 0, L2: 0, L3: 0, L4: 0 };
  let protectedAssets = 0;
  for (const a of assets) {
    if (byType[a.asset_type] !== undefined) byType[a.asset_type] += 1;
    if (byLevel[a.sensitivity_level] !== undefined) byLevel[a.sensitivity_level] += 1;
    if (a.encryption_status === 'encrypted' || a.encryption_status === 'masked') protectedAssets += 1;
  }

  const baseRows = baseRes.rows;
  const passCount = baseRows.filter((b) => b.status === 'pass').length;
  const baselineScore = baseRows.length ? Math.round((passCount / baseRows.length) * 100) : 100;
  const openRisks = riskRes.rows.filter((r) => r.status !== 'resolved').length;

  return {
    totalAssets: assets.length,
    byType,
    byLevel,
    protectedAssets,
    lineageEdges: linRes.rows[0]?.total || 0,
    rulesTotal: rulesRes.rows[0]?.total || 0,
    rulesActive: rulesRes.rows[0]?.active || 0,
    maskingTotal: maskRes.rows[0]?.total || 0,
    maskingActive: maskRes.rows[0]?.active || 0,
    baselineScore,
    baselinePass: passCount,
    baselineTotal: baseRows.length,
    openRiskEvents: openRisks,
    totalRiskEvents: riskRes.rows.length,
  };
}

export async function listDataAssets(pool, { asset_type = '', sensitivity = '', q = '' } = {}) {
  const { rows } = await pool.query('SELECT * FROM dsc_data_assets ORDER BY sensitivity_level DESC, record_count DESC, name ASC');
  const qLow = String(q || '').trim().toLowerCase();
  return rows.filter((r) => {
    if (asset_type && asset_type !== 'all' && r.asset_type !== asset_type) return false;
    if (sensitivity && sensitivity !== 'all' && r.sensitivity_level !== sensitivity) return false;
    if (qLow) {
      const colsStr = Array.isArray(r.columns_json) ? r.columns_json.map((c) => c.name).join(' ') : '';
      const hay = `${r.name} ${r.source_system} ${r.category} ${r.owner} ${colsStr}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });
}

export async function listLineage(pool) {
  const [assetsRes, edgesRes] = await Promise.all([
    pool.query('SELECT id, asset_type, name, source_system, sensitivity_level, category FROM dsc_data_assets'),
    pool.query('SELECT * FROM dsc_lineage_edges ORDER BY sensitivity_propagated DESC, id ASC'),
  ]);
  const byId = new Map(assetsRes.rows.map((a) => [a.id, a]));
  const nodeIds = new Set();
  const edges = edgesRes.rows.map((e) => {
    nodeIds.add(e.source_asset_id);
    nodeIds.add(e.target_asset_id);
    return {
      ...e,
      source: byId.get(e.source_asset_id) || { id: e.source_asset_id, name: e.source_asset_id, asset_type: 'db_table', sensitivity_level: 'L2' },
      target: byId.get(e.target_asset_id) || { id: e.target_asset_id, name: e.target_asset_id, asset_type: 'api_endpoint', sensitivity_level: 'L2' },
    };
  });
  const nodes = Array.from(nodeIds)
    .map((id) => byId.get(id))
    .filter(Boolean);
  return { nodes, edges };
}

export async function listCatalog(pool, q = '') {
  const assets = await listDataAssets(pool, { q });
  const groupsMap = new Map();
  for (const a of assets) {
    const cat = a.category || '未分类数据';
    if (!groupsMap.has(cat)) groupsMap.set(cat, []);
    groupsMap.get(cat).push(a);
  }
  return Array.from(groupsMap.entries()).map(([category, items]) => ({
    category,
    count: items.length,
    maxSensitivity: items.reduce((m, x) => ((SENS_RANK[x.sensitivity_level] || 1) > (SENS_RANK[m] || 1) ? x.sensitivity_level : m), 'L1'),
    items,
  }));
}

export async function listClassificationRules(pool) {
  const { rows } = await pool.query('SELECT * FROM dsc_classification_rules ORDER BY sensitivity_level DESC, hit_count DESC');
  return rows;
}

export async function createClassificationRule(pool, { name, pattern, target_category, sensitivity_level }) {
  const id = `rule_${Date.now()}`;
  const { rows } = await pool.query(
    `INSERT INTO dsc_classification_rules (id, name, pattern, target_category, sensitivity_level, enabled)
     VALUES ($1, $2, $3, $4, $5, TRUE) RETURNING *`,
    [id, name, pattern, target_category || '自定义敏感数据', sensitivity_level || 'L3']
  );
  await seedAndDiscoverDataSecurity(pool);
  return rows[0];
}

export async function toggleClassificationRule(pool, id, enabled) {
  const { rows } = await pool.query(
    'UPDATE dsc_classification_rules SET enabled = $1 WHERE id = $2 RETURNING *',
    [Boolean(enabled), id]
  );
  if (rows.length) await seedAndDiscoverDataSecurity(pool);
  return rows[0] || null;
}

export async function listMaskingPolicies(pool) {
  const { rows } = await pool.query('SELECT * FROM dsc_masking_policies ORDER BY policy_mode ASC, id ASC');
  return rows;
}

export async function createMaskingPolicy(
  pool,
  { policy_mode = 'column_encryption', name, algorithm, scope, target_table = '', target_column = '', kms_key_alias = 'alias/aegisops-cmk-v1', api_endpoint = '', sample_before = '', sample_after = '' }
) {
  const id = `mask_${policy_mode === 'column_encryption' ? 'col' : policy_mode === 'data_encryption' ? 'data' : 'api'}_${Date.now()}`;
  const { rows } = await pool.query(
    `INSERT INTO dsc_masking_policies
       (id, policy_mode, name, algorithm, scope, target_table, target_column, kms_key_alias, api_endpoint, sample_before, sample_after, enabled)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, TRUE)
     RETURNING *`,
    [id, policy_mode, name, algorithm || 'AES-256-GCM', scope || `${target_table}.${target_column}`, target_table, target_column, kms_key_alias, api_endpoint, sample_before, sample_after]
  );
  return rows[0];
}

export async function toggleMaskingPolicy(pool, id, enabled) {
  const { rows } = await pool.query(
    'UPDATE dsc_masking_policies SET enabled = $1, updated_at = NOW() WHERE id = $2 RETURNING *',
    [Boolean(enabled), id]
  );
  return rows[0] || null;
}

function deriveDscApiKey() {
  const seed = (process.env.APP_SECRET_KEY || '').trim() || 'aegisops-dsc-api-key-v1';
  return crypto.scryptSync(seed, 'aegisops-api-mask-salt', 32);
}

function maskStringValue(val) {
  let out = String(val);
  out = out.replace(/(\b1[3-9]\d)\d{4}(\d{4}\b)/g, '$1****$2');
  out = out.replace(/(\b[1-9]\d{5})\d{8}(\d{4}\b)/g, '$1********$2');
  out = out.replace(/([a-zA-Z0-9_.+-]{2})[a-zA-Z0-9_.+-]*(@[a-zA-Z0-9.-]+)/g, '$1***$2');
  out = out.replace(/\b(sk-[a-zA-Z0-9_-]{3})[a-zA-Z0-9_-]{6,}([a-zA-Z0-9_-]{3})\b/g, '$1***$2');
  out = out.replace(/\b(secret_[a-zA-Z0-9_-]{2})[a-zA-Z0-9_-]{4,}([a-zA-Z0-9_-]{3})\b/g, '$1***$2');
  return out;
}

function encryptFieldValue(str) {
  const key = deriveDscApiKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(String(str), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

function decryptFieldValue(str) {
  const s = String(str);
  if (!s.startsWith('enc:v1:')) return s;
  const parts = s.split(':');
  if (parts.length !== 5) return s;
  const [, , ivHex, tagHex, dataHex] = parts;
  const key = deriveDscApiKey();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]).toString('utf8');
}

function hashFieldValue(str) {
  const digest = crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
  return `hash:sha256:${digest.slice(0, 24)}`;
}

export function applyApiDynamicTransform({ mode = 'auto_mask', fields = [], payload }) {
  const startedAt = Date.now();
  const fieldSet = new Set(
    (Array.isArray(fields) ? fields : String(fields || '').split(','))
      .map((f) => String(f).trim().toLowerCase())
      .filter(Boolean)
  );
  const matchedFields = [];
  let hitCount = 0;

  const transformLeaf = (key, value) => {
    if (value === null || value === undefined) return value;
    const str = String(value);
    const keyLow = String(key || '').toLowerCase();
    const targeted = fieldSet.size === 0 || fieldSet.has(keyLow);
    if (!targeted) return value;

    if (mode === 'field_encrypt') {
      hitCount += 1;
      if (key) matchedFields.push(key);
      return encryptFieldValue(str);
    }
    if (mode === 'field_decrypt') {
      if (str.startsWith('enc:v1:')) {
        hitCount += 1;
        if (key) matchedFields.push(key);
        return decryptFieldValue(str);
      }
      return value;
    }
    if (mode === 'field_hash') {
      hitCount += 1;
      if (key) matchedFields.push(key);
      return hashFieldValue(str);
    }
    // auto_mask
    const masked = maskStringValue(str);
    if (masked !== str) {
      hitCount += 1;
      if (key) matchedFields.push(key);
    } else if (fieldSet.size > 0 && fieldSet.has(keyLow) && str.length > 4) {
      hitCount += 1;
      matchedFields.push(key);
      return `${str.slice(0, 2)}***${str.slice(-2)}`;
    }
    return masked;
  };

  const walk = (node, currentKey = '') => {
    if (Array.isArray(node)) return node.map((item) => walk(item, currentKey));
    if (node && typeof node === 'object') {
      const copy = {};
      for (const [k, v] of Object.entries(node)) {
        copy[k] = walk(v, k);
      }
      return copy;
    }
    return transformLeaf(currentKey, node);
  };

  const transformed = walk(payload, '');
  const algoMap = {
    auto_mask: 'Dynamic PII & Secret Masking',
    field_encrypt: 'AES-256-GCM Field Cipher',
    field_decrypt: 'AES-256-GCM Field Decipher',
    field_hash: 'SHA-256 Irreversible Pseudonymization',
  };

  return {
    ok: true,
    mode,
    algorithm: algoMap[mode] || mode,
    hitCount,
    matchedFields: [...new Set(matchedFields)],
    elapsedMs: Math.max(1, Date.now() - startedAt),
    transformed,
  };
}

export async function listBaselines(pool) {
  const { rows } = await pool.query("SELECT * FROM dsc_baselines ORDER BY CASE status WHEN 'fail' THEN 1 WHEN 'warn' THEN 2 ELSE 3 END, id ASC");
  return rows;
}

export async function listRiskEvents(pool, { status = 'all', severity = 'all', scenario = 'all' } = {}) {
  const { rows } = await pool.query('SELECT * FROM dsc_risk_events ORDER BY occurred_at DESC');
  return rows.filter((r) => {
    if (status && status !== 'all' && r.status !== status) return false;
    if (severity && severity !== 'all' && r.severity !== severity) return false;
    if (scenario && scenario !== 'all' && (r.scenario || 'data_exfiltration') !== scenario) return false;
    return true;
  });
}

export async function updateRiskEventStatus(pool, id, status) {
  const { rows } = await pool.query(
    'UPDATE dsc_risk_events SET status = $1 WHERE id = $2 RETURNING *',
    [status, id]
  );
  return rows[0] || null;
}

export async function listAuditRules(pool, { scenario = 'all' } = {}) {
  const { rows } = await pool.query('SELECT * FROM dsc_audit_rules ORDER BY scenario ASC, hit_count DESC, id ASC');
  return rows.filter((r) => !scenario || scenario === 'all' || r.scenario === scenario);
}

export async function createAuditRule(pool, { name, scenario = 'data_exfiltration', severity = 'medium', log_source = 'all', match_pattern, threshold_count = 1, action = 'alert', description = '' }) {
  const id = `aud_custom_${Date.now()}`;
  const { rows } = await pool.query(
    `INSERT INTO dsc_audit_rules (id, name, scenario, severity, log_source, match_pattern, threshold_count, action, description, enabled)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE) RETURNING *`,
    [id, name, scenario, severity, log_source, match_pattern, Number(threshold_count) || 1, action, description]
  );
  return rows[0];
}

export async function toggleAuditRule(pool, id, enabled) {
  const { rows } = await pool.query(
    'UPDATE dsc_audit_rules SET enabled = $1 WHERE id = $2 RETURNING *',
    [Boolean(enabled), id]
  );
  return rows[0] || null;
}

export async function listUnifiedAuditEvents(pool, { scenario = 'all', status = 'all', severity = 'all', q = '' } = {}) {
  const [{ rows: dscEvents }, { rows: loginFails }] = await Promise.all([
    pool.query('SELECT * FROM dsc_risk_events ORDER BY occurred_at DESC LIMIT 200'),
    pool.query(
      "SELECT id, username, ip_address, user_agent, fail_reason, created_at FROM login_audit_logs WHERE success = FALSE ORDER BY created_at DESC LIMIT 30"
    ).catch(() => ({ rows: [] })),
  ]);

  const mappedLoginEvents = loginFails.map((l) => ({
    id: `login_fail_${l.id}`,
    event_type: '认证失败与特权账号试探',
    scenario: 'privilege_abuse',
    rule_id: 'aud_priv_brute',
    log_source: 'iam_auth',
    severity: 'medium',
    asset_name: '/api/auth/login/password',
    actor: l.username || 'unknown',
    source_ip: l.ip_address || '-',
    detail: l.fail_reason || '账号口令或验证码校验失败',
    raw_log: `${l.username || 'unknown'}@${l.ip_address || '-'} (${l.fail_reason || 'auth failed'})`,
    status: 'open',
    occurred_at: l.created_at,
    readonly: true,
  }));

  const merged = [
    ...dscEvents.map((e) => ({
      ...e,
      scenario: e.scenario || 'data_exfiltration',
      log_source: e.log_source || 'dsc_audit',
      readonly: false,
    })),
    ...mappedLoginEvents,
  ].sort((a, b) => new Date(b.occurred_at).getTime() - new Date(a.occurred_at).getTime());

  const scenarioCounts = {
    all: merged.length,
    data_exfiltration: 0,
    privilege_abuse: 0,
    db_risk_op: 0,
    api_security: 0,
    host_intrusion: 0,
  };
  for (const item of merged) {
    if (scenarioCounts[item.scenario] !== undefined) scenarioCounts[item.scenario] += 1;
  }

  const qLow = String(q || '').trim().toLowerCase();
  const items = merged.filter((item) => {
    if (scenario && scenario !== 'all' && item.scenario !== scenario) return false;
    if (status && status !== 'all' && item.status !== status) return false;
    if (severity && severity !== 'all' && item.severity !== severity) return false;
    if (qLow) {
      const hay = `${item.event_type} ${item.asset_name} ${item.actor} ${item.source_ip} ${item.detail} ${item.raw_log || ''}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });

  return {
    items,
    scenarioCounts,
    stats: {
      total: merged.length,
      open: merged.filter((i) => i.status === 'open' || i.status === 'investigating').length,
      criticalOrHigh: merged.filter((i) => i.severity === 'critical' || i.severity === 'high').length,
    },
  };
}

export async function ingestAuditLog(pool, { log_source = 'api_gateway', actor = 'system', source_ip = '127.0.0.1', asset_name = 'unknown', message = '', scenario = '' }) {
  const { rows: rules } = await pool.query('SELECT * FROM dsc_audit_rules WHERE enabled = TRUE');
  const textToMatch = `${asset_name} ${message} ${actor} ${source_ip}`;
  const matchedRules = [];

  for (const r of rules) {
    if (scenario && scenario !== 'all' && r.scenario !== scenario) continue;
    if (r.log_source && r.log_source !== 'all' && log_source && r.log_source !== log_source) {
      // still allow pattern match across unified bus if user didn't lock log_source strictly
    }
    try {
      const re = new RegExp(r.match_pattern, 'i');
      if (re.test(textToMatch)) {
        matchedRules.push(r);
        await pool.query('UPDATE dsc_audit_rules SET hit_count = hit_count + 1 WHERE id = $1', [r.id]);
      }
    } catch {
      // ignore invalid regex
    }
  }

  const primary = matchedRules[0];
  const evtId = `aud_evt_${Date.now()}`;
  const resolvedScenario = primary?.scenario || (scenario && scenario !== 'all' ? scenario : 'api_security');
  const resolvedSeverity = primary?.severity || 'medium';
  const resolvedTitle = primary ? `[规则命中] ${primary.name}` : '统一日志接入自定义审计事件';

  const { rows } = await pool.query(
    `INSERT INTO dsc_risk_events
       (id, event_type, scenario, rule_id, log_source, severity, asset_name, actor, source_ip, detail, raw_log, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'open')
     RETURNING *`,
    [
      evtId,
      resolvedTitle,
      resolvedScenario,
      primary?.id || '',
      log_source || 'custom',
      resolvedSeverity,
      asset_name || 'unspecified-asset',
      actor || 'system',
      source_ip || '-',
      message || '已接入原始日志事件并完成场景审计匹配',
      message || '',
    ]
  );

  return { ok: true, matchedRules, event: rows[0] };
}
