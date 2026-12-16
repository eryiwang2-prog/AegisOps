import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { decryptSecret, encryptSecret, maskSecret } from './securityGuard.js';

const DEFAULT_SUBDOMAINS = ['www', 'api', 'admin', 'portal', 'app', 'sso', 'm', 'dev', 'docs', 'mail', 'gateway'];

function badRequest(message) {
  const err = new Error(message);
  err.status = 400;
  return err;
}

function assertNotMetadataTarget(host) {
  const clean = String(host || '').trim().toLowerCase();
  if (!clean) throw badRequest('目标主机或域名不能为空');
  if (clean === '169.254.169.254' || clean.includes('metadata.google') || clean === '100.100.100.200') {
    throw badRequest('禁止探测云元数据保留地址');
  }
}

export async function seedDefaultPlatformAssets(pool) {
  const { rows: dbCnt } = await pool.query('SELECT COUNT(*)::int AS cnt FROM asset_platform_databases');
  if (dbCnt[0].cnt === 0) {
    const defaults = [
      {
        id: 'db_aegis_pg',
        name: 'AegisOps 核心数据库 (vulnhub)',
        engine: 'PostgreSQL',
        version: '16.x',
        host: process.env.PGHOST || 'postgres',
        port: Number(process.env.PGPORT || 5432),
        business_unit: '安全运营中台',
        owner: '平台DBA',
        source_type: 'platform_builtin',
      },
      {
        id: 'db_aegis_redis',
        name: 'AegisOps 实时消息缓存总线',
        engine: 'Redis',
        version: '7.x',
        host: process.env.REDIS_HOST || 'redis',
        port: Number(process.env.REDIS_PORT || 6379),
        business_unit: '安全运营中台',
        owner: '平台运维',
        source_type: 'platform_builtin',
      },
    ];
    for (const d of defaults) {
      await pool.query(
        `INSERT INTO asset_platform_databases (id, name, engine, version, host, port, business_unit, owner, source_type, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending') ON CONFLICT (id) DO NOTHING`,
        [d.id, d.name, d.engine, d.version, d.host, d.port, d.business_unit, d.owner, d.source_type]
      );
    }
  }
}

// =========================================================================
// 1. Hosts (Cloud API / PAM Bastion / Open Agent / Manual)
// =========================================================================
export async function listPlatformHosts(pool) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_hosts ORDER BY last_synced_at DESC, created_at DESC');
  return rows;
}

export async function createPlatformHost(pool, payload) {
  const hostname = String(payload.hostname || '').trim();
  if (!hostname) throw badRequest('主机名不能为空');
  const id = payload.id ? String(payload.id) : `phost_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const components = Array.isArray(payload.components) ? payload.components : [];
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_hosts
       (id, hostname, ip_address, public_ip, os_name, vendor, region, business_unit, owner, source_type, source_id, ports, components_json, status, last_synced_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, NOW())
     ON CONFLICT (id) DO UPDATE SET
       hostname = EXCLUDED.hostname,
       ip_address = EXCLUDED.ip_address,
       public_ip = EXCLUDED.public_ip,
       os_name = EXCLUDED.os_name,
       vendor = EXCLUDED.vendor,
       region = EXCLUDED.region,
       business_unit = EXCLUDED.business_unit,
       owner = EXCLUDED.owner,
       ports = EXCLUDED.ports,
       components_json = EXCLUDED.components_json,
       status = EXCLUDED.status,
       last_synced_at = NOW()
     RETURNING *`,
    [
      id,
      hostname,
      String(payload.ip_address || '').trim(),
      String(payload.public_ip || '').trim(),
      String(payload.os_name || 'Linux').trim(),
      String(payload.vendor || '自建 / IDC').trim(),
      String(payload.region || 'default').trim(),
      String(payload.business_unit || '核心业务线').trim(),
      String(payload.owner || '运维值班').trim(),
      String(payload.source_type || 'manual').trim(),
      String(payload.source_id || '').trim(),
      String(payload.ports || '').trim(),
      JSON.stringify(components),
      String(payload.status || 'online').trim(),
    ]
  );
  return rows[0];
}

export async function deletePlatformHost(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM asset_platform_hosts WHERE id = $1', [id]);
  return rowCount > 0;
}

// =========================================================================
// 2. Databases (Manual / API Sync + Live TCP/Protocol Probe Scan)
// =========================================================================
export async function listPlatformDatabases(pool) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_databases ORDER BY created_at DESC');
  return rows;
}

export async function createPlatformDatabase(pool, payload) {
  const name = String(payload.name || '').trim();
  const engine = String(payload.engine || 'PostgreSQL').trim();
  const host = String(payload.host || '').trim();
  const port = Number(payload.port || 5432);
  if (!name || !host) throw badRequest('数据库实例名称与主机地址不能为空');
  assertNotMetadataTarget(host);

  const id = `pdb_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_databases
       (id, name, engine, version, host, port, business_unit, owner, source_type, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending')
     RETURNING *`,
    [
      id,
      name,
      engine,
      String(payload.version || '').trim(),
      host,
      Number.isFinite(port) && port > 0 ? port : 5432,
      String(payload.business_unit || '数据中心').trim(),
      String(payload.owner || 'DBA团队').trim(),
      String(payload.source_type || 'manual').trim(),
    ]
  );
  return rows[0];
}

function tcpProbeDatabase(host, port, engine) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const engLow = String(engine || '').toLowerCase();
    let settled = false;
    const finish = (status, banner = '') => {
      if (settled) return;
      settled = true;
      resolve({ status, latencyMs: Math.max(1, Date.now() - startedAt), banner });
    };

    const socket = net.createConnection({ host, port });
    socket.setTimeout(3500);

    socket.on('connect', () => {
      if (engLow.includes('redis')) {
        socket.write('PING\r\n');
      } else if (engLow.includes('postgres')) {
        // Send PostgreSQL SSLRequest packet (len=8, code=80877103) to safely inspect SSL response byte ('S' or 'N')
        const sslReq = Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);
        socket.write(sslReq);
      } else {
        setTimeout(() => {
          socket.destroy();
          finish('online', `${engine} TCP/${port} 端口可达`);
        }, 250);
      }
    });

    socket.on('data', (buf) => {
      const text = buf.toString('utf8').replace(/[^\x20-\x7E]/g, '').trim();
      let banner = text.slice(0, 80);
      if (engLow.includes('postgres') && buf.length === 1) {
        const ch = buf.toString('ascii');
        banner = ch === 'S' ? 'PostgreSQL SSL Supported' : ch === 'N' ? 'PostgreSQL Handshake OK (Plaintext/SCRAM)' : `PostgreSQL Response (${ch})`;
      } else if (engLow.includes('redis')) {
        banner = text.includes('PONG') ? 'Redis PONG (No Auth)' : text.includes('NOAUTH') ? 'Redis Auth Required (NOAUTH)' : `Redis: ${banner}`;
      }
      socket.destroy();
      finish('online', banner || `${engine} Handshake OK`);
    });

    socket.on('timeout', () => {
      socket.destroy();
      finish('offline', `连接 ${host}:${port} 超时 (3.5s)`);
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish('offline', err?.message || `无法连接 ${host}:${port}`);
    });
  });
}

export async function scanPlatformDatabase(pool, id) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_databases WHERE id = $1', [id]);
  if (!rows.length) return null;
  const db = rows[0];
  assertNotMetadataTarget(db.host);
  const probe = await tcpProbeDatabase(db.host, Number(db.port), db.engine);
  const tlsEnabled = probe.banner.includes('SSL Supported') || probe.banner.includes('TLS');

  const { rows: updated } = await pool.query(
    `UPDATE asset_platform_databases
     SET status = $1, latency_ms = $2, detected_banner = $3, tls_enabled = $4, last_scanned_at = NOW()
     WHERE id = $5
     RETURNING *`,
    [probe.status, probe.latencyMs, probe.banner, tlsEnabled, id]
  );
  return updated[0];
}

export async function deletePlatformDatabase(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM asset_platform_databases WHERE id = $1', [id]);
  return rowCount > 0;
}

// =========================================================================
// 3. Websites (Domain / IP Manual + Root-Domain Subdomain Discovery + Probe)
// =========================================================================
function parseWebTargetInput(rawTarget, explicitProtocol, explicitPort) {
  let raw = String(rawTarget || '').trim();
  if (!raw) throw badRequest('网站域名或 IP 不能为空');
  let protocol = explicitProtocol || 'https';
  let port = explicitPort ? Number(explicitPort) : 0;

  if (/^https?:\/\//i.test(raw)) {
    const u = new URL(raw);
    protocol = u.protocol.replace(':', '');
    raw = u.hostname;
    if (!port && u.port) port = Number(u.port);
  } else if (raw.includes('/') || raw.includes(':')) {
    const cleanHostPort = raw.split('/')[0];
    const [h, p] = cleanHostPort.split(':');
    raw = h;
    if (!port && p) port = Number(p);
  }

  assertNotMetadataTarget(raw);
  const isIp = net.isIP(raw) !== 0;
  if (!port) port = protocol === 'http' ? 80 : 443;

  let rootDomain = '';
  if (!isIp) {
    const parts = raw.split('.').filter(Boolean);
    rootDomain = parts.length >= 2 ? parts.slice(-2).join('.') : raw;
  }

  return {
    target: raw,
    target_type: isIp ? 'ip' : 'domain',
    root_domain: rootDomain,
    protocol,
    port,
  };
}

function getTlsIssuer(host, port) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: 3000 },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const issuer = cert?.issuer?.O || cert?.issuer?.CN || 'TLS Certificate Valid';
          socket.end();
          resolve(String(issuer));
        } catch {
          socket.end();
          resolve('');
        }
      }
    );
    socket.on('error', () => {
      socket.destroy();
      resolve('');
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve('');
    });
  });
}

async function probeHttpTarget(target, protocol, port) {
  let resolvedIp = net.isIP(target) ? target : '';
  if (!resolvedIp) {
    try {
      const rec = await dns.lookup(target);
      resolvedIp = rec.address || '';
    } catch {
      resolvedIp = '';
    }
  }

  const defaultPort = (protocol === 'https' && port === 443) || (protocol === 'http' && port === 80);
  const url = `${protocol}://${target}${defaultPort ? '' : `:${port}`}/`;

  let httpStatus = null;
  let title = '';
  let serverHeader = '';
  let techStack = '';
  let tlsIssuer = '';
  let status = 'unreachable';

  try {
    const resp = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(4500),
      headers: { 'User-Agent': 'AegisOps-AssetScanner/1.0' },
    });
    httpStatus = resp.status;
    status = resp.status < 500 ? 'online' : 'warn';
    serverHeader = resp.headers.get('server') || '';
    const poweredBy = resp.headers.get('x-powered-by') || '';
    const body = await resp.text();
    const titleMatch = body.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
    title = titleMatch ? titleMatch[1].trim().replace(/\s+/g, ' ') : '';
    const stackHints = [serverHeader, poweredBy];
    if (/react|__next/i.test(body)) stackHints.push('React/Next.js');
    if (/nginx/i.test(serverHeader)) stackHints.push('Nginx');
    techStack = [...new Set(stackHints.filter(Boolean))].join(' · ');
  } catch {
    status = 'unreachable';
  }

  if (protocol === 'https' && status !== 'unreachable') {
    tlsIssuer = await getTlsIssuer(target, port);
  }

  return { resolvedIp, httpStatus, title, serverHeader, techStack, tlsIssuer, status };
}

export async function listPlatformWebsites(pool) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_websites ORDER BY last_scanned_at DESC NULLS LAST, created_at DESC');
  return rows;
}

export async function createPlatformWebsite(pool, payload) {
  const parsed = parseWebTargetInput(payload.target, payload.protocol, payload.port);
  const id = `pweb_${parsed.target.replace(/[^a-zA-Z0-9]/g, '_')}_${parsed.port}`;
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_websites
       (id, target, target_type, root_domain, protocol, port, business_unit, owner, source_type, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending')
     ON CONFLICT (id) DO UPDATE SET
       business_unit = EXCLUDED.business_unit,
       owner = EXCLUDED.owner
     RETURNING *`,
    [
      id,
      parsed.target,
      parsed.target_type,
      String(payload.root_domain || parsed.root_domain).trim(),
      parsed.protocol,
      parsed.port,
      String(payload.business_unit || 'Web业务线').trim(),
      String(payload.owner || '安全运营').trim(),
      String(payload.source_type || 'manual').trim(),
    ]
  );
  return rows[0];
}

export async function scanPlatformWebsite(pool, id) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_websites WHERE id = $1', [id]);
  if (!rows.length) return null;
  const site = rows[0];
  assertNotMetadataTarget(site.target);

  let probe = await probeHttpTarget(site.target, site.protocol || 'https', Number(site.port || 443));
  let finalProtocol = site.protocol || 'https';
  let finalPort = Number(site.port || 443);
  if (probe.status === 'unreachable' && finalProtocol === 'https' && finalPort === 443) {
    const httpFallback = await probeHttpTarget(site.target, 'http', 80);
    if (httpFallback.status !== 'unreachable') {
      probe = httpFallback;
      finalProtocol = 'http';
      finalPort = 80;
    }
  }

  const { rows: updated } = await pool.query(
    `UPDATE asset_platform_websites
     SET protocol = $1, port = $2, resolved_ip = $3, http_status = $4, title = $5,
         server_header = $6, tech_stack = $7, tls_issuer = $8, status = $9, last_scanned_at = NOW()
     WHERE id = $10
     RETURNING *`,
    [
      finalProtocol,
      finalPort,
      probe.resolvedIp,
      probe.httpStatus,
      probe.title,
      probe.serverHeader,
      probe.techStack,
      probe.tlsIssuer,
      probe.status,
      id,
    ]
  );
  return updated[0];
}

export async function discoverRootDomainWebsites(pool, { root_domain, custom_subdomains = '', business_unit = 'Web业务线', owner = '安全运营' }) {
  const cleanRoot = String(root_domain || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .toLowerCase();
  if (!cleanRoot || !cleanRoot.includes('.')) throw badRequest('请输入有效的一级域名，例如 example.com');
  assertNotMetadataTarget(cleanRoot);

  const customList = String(custom_subdomains || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const candidates = [cleanRoot, ...[...new Set([...DEFAULT_SUBDOMAINS, ...customList])].map((sub) => `${sub}.${cleanRoot}`)];

  const resolvedHosts = [];
  await Promise.all(
    candidates.map(async (domain) => {
      try {
        const ips = await dns.resolve4(domain);
        if (ips.length > 0) {
          resolvedHosts.push({ domain, ip: ips[0] });
        }
      } catch {
        // unresolved subdomain skipped
      }
    })
  );

  const discovered = [];
  for (const item of resolvedHosts) {
    let probe = await probeHttpTarget(item.domain, 'https', 443);
    let protocol = 'https';
    let port = 443;
    if (probe.status === 'unreachable') {
      const fallback = await probeHttpTarget(item.domain, 'http', 80);
      if (fallback.status !== 'unreachable') {
        probe = fallback;
        protocol = 'http';
        port = 80;
      }
    }
    const id = `pweb_${item.domain.replace(/[^a-zA-Z0-9]/g, '_')}_${port}`;
    const { rows } = await pool.query(
      `INSERT INTO asset_platform_websites
         (id, target, target_type, root_domain, protocol, port, resolved_ip, http_status, title, server_header, tech_stack, tls_issuer, business_unit, owner, source_type, status, last_scanned_at)
       VALUES ($1, $2, 'domain', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'root_domain_discovery', $14, NOW())
       ON CONFLICT (id) DO UPDATE SET
         resolved_ip = EXCLUDED.resolved_ip,
         http_status = EXCLUDED.http_status,
         title = EXCLUDED.title,
         server_header = EXCLUDED.server_header,
         tech_stack = EXCLUDED.tech_stack,
         tls_issuer = EXCLUDED.tls_issuer,
         status = EXCLUDED.status,
         last_scanned_at = NOW()
       RETURNING *`,
      [
        id,
        item.domain,
        cleanRoot,
        protocol,
        port,
        probe.resolvedIp || item.ip,
        probe.httpStatus,
        probe.title,
        probe.serverHeader,
        probe.techStack,
        probe.tlsIssuer,
        business_unit,
        owner,
        probe.status === 'unreachable' ? 'dns_only' : probe.status,
      ]
    );
    discovered.push(rows[0]);
  }

  return {
    ok: true,
    root_domain: cleanRoot,
    checkedCount: candidates.length,
    resolvedCount: resolvedHosts.length,
    discovered,
  };
}

export async function deletePlatformWebsite(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM asset_platform_websites WHERE id = $1', [id]);
  return rowCount > 0;
}

// =========================================================================
// 4. External Integrations (Cloud APIs / PAM Bastion / DB API) & Open Agents
// =========================================================================
export async function listAssetIntegrations(pool) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_integrations ORDER BY created_at DESC');
  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    category: r.category,
    provider: r.provider,
    endpoint: r.endpoint,
    region: r.region,
    auth_key: r.auth_key,
    has_secret: Boolean(r.auth_secret_enc),
    secret_masked: r.auth_secret_enc ? maskSecret(r.auth_secret_enc) : '',
    extra_config_json: r.extra_config_json,
    enabled: r.enabled,
    last_status: r.last_status,
    last_message: r.last_message,
    synced_count: r.synced_count,
    last_synced_at: r.last_synced_at,
  }));
}

export async function createAssetIntegration(pool, payload) {
  const name = String(payload.name || '').trim();
  const endpoint = String(payload.endpoint || '').trim();
  if (!name || !endpoint) throw badRequest('对接名称与 API 地址不能为空');
  const parsed = new URL(endpoint);
  assertNotMetadataTarget(parsed.hostname);

  const id = `aint_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const secretEnc = payload.auth_secret ? encryptSecret(String(payload.auth_secret)) : '';
  const { rows } = await pool.query(
    `INSERT INTO asset_platform_integrations
       (id, name, category, provider, endpoint, region, auth_key, auth_secret_enc, extra_config_json, enabled, last_status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, TRUE, 'configured')
     RETURNING *`,
    [
      id,
      name,
      String(payload.category || 'cloud_api'),
      String(payload.provider || 'custom_api'),
      endpoint,
      String(payload.region || '').trim(),
      String(payload.auth_key || '').trim(),
      secretEnc,
      JSON.stringify(payload.extra_config_json || {}),
    ]
  );
  return {
    ...rows[0],
    auth_secret_enc: undefined,
    has_secret: Boolean(secretEnc),
  };
}

export async function syncAssetIntegration(pool, id) {
  const { rows } = await pool.query('SELECT * FROM asset_platform_integrations WHERE id = $1', [id]);
  if (!rows.length) return null;
  const cfg = rows[0];
  const secret = cfg.auth_secret_enc ? decryptSecret(cfg.auth_secret_enc) : '';

  const headers = { Accept: 'application/json' };
  if (secret) {
    headers.Authorization = `Bearer ${secret}`;
  }
  if (cfg.auth_key) {
    headers['X-Access-Key'] = cfg.auth_key;
  }

  let synced = 0;
  let status = 'ok';
  let message = '';

  try {
    const resp = await fetch(cfg.endpoint, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(8000),
    });
    if (!resp.ok) {
      throw new Error(`上游接口返回 HTTP ${resp.status}`);
    }
    const json = await resp.json();
    const list = Array.isArray(json)
      ? json
      : Array.isArray(json?.items)
      ? json.items
      : Array.isArray(json?.data)
      ? json.data
      : Array.isArray(json?.results)
      ? json.results
      : Array.isArray(json?.instances)
      ? json.instances
      : [];

    for (const item of list) {
      if (cfg.category === 'db_api') {
        const dbHost = item.host || item.endpoint || item.ip;
        const dbName = item.name || item.instance_id || dbHost;
        if (!dbHost) continue;
        await pool.query(
          `INSERT INTO asset_platform_databases (id, name, engine, version, host, port, business_unit, owner, source_type, status)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'db_api', 'pending')
           ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, port = EXCLUDED.port`,
          [
            `pdb_${cfg.id}_${String(dbName).replace(/[^a-zA-Z0-9_-]/g, '_')}`,
            String(dbName),
            String(item.engine || item.type || 'PostgreSQL'),
            String(item.version || ''),
            String(dbHost),
            Number(item.port || 5432),
            String(item.business_unit || cfg.name),
            String(item.owner || 'API同步'),
          ]
        );
        synced += 1;
      } else {
        const hostname = item.hostname || item.name || item.instance_name || item.ip || item.ip_address;
        if (!hostname) continue;
        await createPlatformHost(pool, {
          id: `phost_${cfg.id}_${String(hostname).replace(/[^a-zA-Z0-9_-]/g, '_')}`,
          hostname: String(hostname),
          ip_address: item.ip || item.ip_address || item.private_ip || '',
          public_ip: item.public_ip || '',
          os_name: item.os || item.os_name || 'Linux',
          vendor: item.vendor || cfg.provider,
          region: item.region || cfg.region || 'cloud',
          business_unit: item.business_unit || item.asset_group || cfg.name,
          owner: item.owner || '平台同步',
          source_type: cfg.category === 'pam_bastion' ? 'pam_bastion' : 'cloud_api',
          source_id: cfg.id,
          ports: Array.isArray(item.ports) ? item.ports.join(',') : String(item.ports || ''),
          components: Array.isArray(item.components) ? item.components : [],
          status: item.status || 'online',
        });
        synced += 1;
      }
    }
    message = `成功同步 ${synced} 条资产记录`;
  } catch (err) {
    status = 'failed';
    message = err?.message || '同步失败';
  }

  await pool.query(
    `UPDATE asset_platform_integrations
     SET last_status = $1, last_message = $2, synced_count = $3, last_synced_at = NOW()
     WHERE id = $4`,
    [status, message, synced, id]
  );

  return { ok: status === 'ok', status, message, synced };
}

export async function deleteAssetIntegration(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM asset_platform_integrations WHERE id = $1', [id]);
  return rowCount > 0;
}

export async function ingestOpenAgentHeartbeat(pool, payload) {
  const agentType = String(payload.agent_type || 'osquery').trim();
  const hostname = String(payload.hostname || payload.node || '').trim();
  if (!hostname) throw badRequest('Agent 上报必须提供 hostname');

  return createPlatformHost(pool, {
    id: `agent_${agentType}_${hostname.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
    hostname,
    ip_address: payload.ip || payload.ip_address || '',
    public_ip: payload.public_ip || '',
    os_name: payload.os || payload.os_name || 'Linux',
    vendor: `OpenAgent (${agentType})`,
    region: payload.region || 'agent-mesh',
    business_unit: payload.business_unit || '自动化采集池',
    owner: payload.owner || agentType,
    source_type: 'open_agent',
    source_id: agentType,
    ports: Array.isArray(payload.ports) ? payload.ports.join(',') : String(payload.ports || ''),
    components: Array.isArray(payload.components) ? payload.components : [],
    status: 'online',
  });
}
