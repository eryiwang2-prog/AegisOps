import crypto from 'node:crypto';
import { pool } from '../db.js';
import { assertSafeOutboundUrl, decryptSecret } from './securityGuard.js';

const RULE_TYPE_LABELS = {
  nuclei: 'Nuclei 无害化资产检测模板 (YAML)',
  waf_modsec: 'WAF / ModSecurity 边界防护规则',
  suricata: 'Suricata / Snort IDS 流量检测规则',
  python_audit: 'Python 自动化资产合规巡检脚本',
  sigma: 'Sigma SIEM 日志检测规则 (YAML)',
};

function buildDefensiveFallback({ cve, ruleType, inputPoc }) {
  const cveId = cve?.cve_id || 'CVE-CUSTOM-0001';
  const product = cve?.product || 'Target Application';
  const vendor = cve?.vendor || 'Vendor';
  const cweId = cve?.cwe_id || 'CWE-20';
  const severity = (cve?.severity || 'HIGH').toLowerCase();
  const safeSlug = cveId.replace(/[^A-Za-z0-9]/g, '');
  const numericSid = 9000000 + (parseInt(safeSlug.replace(/\D/g, '').slice(-6), 10) || 100001);

  // Extract path hint from inputPoc or title if present
  const pathMatch = (inputPoc || cve?.title || '').match(/(\/[a-zA-Z0-9_\-/.]{3,60})/);
  const endpointPath = pathMatch ? pathMatch[1] : '/api/v1/status';

  switch (ruleType) {
    case 'waf_modsec':
      return {
        title: `${cveId} — ModSecurity / Nginx WAF 虚拟补丁防护规则`,
        code: `# =============================================================
# ModSecurity v3 / OWASP CRS 边界防护规则
# 针对漏洞: ${cveId} (${vendor} ${product} - ${cweId})
# 防护策略: 拦截异常请求路径特征与高危注入载荷，实现虚拟补丁保护
# =============================================================

SecRule REQUEST_URI "@beginsWith ${endpointPath}" \\
    "id:${numericSid},\\
     phase:1,\\
     deny,\\
     status:403,\\
     log,\\
     auditlog,\\
     msg:'[VulnLens WAF] Blocked suspected ${cveId} probing on ${product}',\\
     tag:'${cveId}',\\
     tag:'${cweId}',\\
     severity:'${severity.toUpperCase()}',\\
     chain"
    SecRule ARGS|REQUEST_HEADERS|REQUEST_BODY "@rx (?:\\.\\./|;|\\|\\||\\$\\(|x-middleware-subrequest|java\\.lang\\.Runtime)" \\
        "t:none,t:urlDecodeUni,t:lowercase"

# Nginx 辅助限流与访问控制建议:
# location ^~ ${endpointPath} {
#     allow 10.0.0.0/8;
#     deny all;
# }`,
        explanation: `该 ModSecurity 链式规则在 Phase 1 请求头/参数解析阶段监控 ${endpointPath} 入口，阻断目录穿越、命令分隔符及已知异常请求头，可在正式版本升级前为 ${vendor} ${product} 提供零停机虚拟补丁。`,
      };

    case 'suricata':
      return {
        title: `${cveId} — Suricata IDS/IPS 异常流量检测规则`,
        code: `# =============================================================
# Suricata 7.x / Snort 3 流量侧检测规则
# 针对漏洞: ${cveId} (${vendor} ${product} - ${cweId})
# =============================================================

alert http $EXTERNAL_NET any -> $HOME_NET any (
    msg:"VULNHUB EXPLOIT-ATTEMPT ${cveId} ${vendor} ${product} Suspicious Request";
    flow:established,to_server;
    http.uri; content:"${endpointPath}"; nocase;
    pcre:"/(\\.\\.\\/|%2e%2e|%3b|\\$\\(|x-middleware-subrequest)/i";
    reference:cve,${cveId};
    classtype:attempted-admin;
    sid:${numericSid};
    rev:1;
    metadata:affected_product ${product.replace(/\s+/g, '_')}, severity ${severity}, created_at 2026_12_10;
)`,
        explanation: `部署至 Suricata / Zeek 旁路流量探针后，可实时告警外部网络针对 ${endpointPath} 发起的异常探测与利用流量，建议结合防火墙策略联动封禁源 IP。`,
      };

    case 'sigma':
      return {
        title: `${cveId} — Sigma SIEM 日志检测规则`,
        code: `title: Potential ${cveId} Exploitation Activity Against ${vendor} ${product}
id: ${crypto.randomUUID()}
status: experimental
description: Detects suspicious HTTP access log patterns associated with ${cveId} (${cweId}) targeting ${product}.
references:
  - https://nvd.nist.gov/vuln/detail/${cveId}
author: VulnLens AI Defense Studio
date: 2026/12/10
tags:
  - attack.initial_access
  - attack.t1190
  - cve.${cveId.toLowerCase()}
logsource:
  category: webserver
detection:
  selection_path:
    cs-uri-stem|contains:
      - '${endpointPath}'
  selection_anomaly:
    sc-status:
      - 200
      - 500
  condition: selection_path and selection_anomaly
falsepositives:
  - Legitimate internal administrative health checks
level: ${severity === 'critical' ? 'critical' : 'high'}`,
        explanation: `该 Sigma 规则可直接转换为 Splunk / Elasticsearch / QRadar / 阿里云 SLS 查询语句，用于在 Web 访问日志与网关日志中回溯排查针对 ${cveId} 的历史探测行为。`,
      };

    case 'python_audit':
      return {
        title: `${cveId} — Python 资产版本与暴露面无害化巡检脚本`,
        code: `#!/usr/bin/env python3
"""
VulnLens 资产合规与暴露面无害化巡检脚本
目标漏洞: ${cveId} (${vendor} ${product})
检查方式: 仅发送只读 HEAD/GET 请求识别响应头与版本号，不执行任何破坏性操作。
"""
import argparse
import sys
import urllib.request
import urllib.error

def check_target(base_url: str, timeout: int = 6) -> dict:
    url = base_url.rstrip("/") + "${endpointPath}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "VulnLens-Compliance-Audit/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            server = resp.headers.get("Server", "Unknown")
            powered = resp.headers.get("X-Powered-By", "")
            return {
                "target": url,
                "status": resp.status,
                "server": server,
                "x_powered_by": powered,
                "exposed": resp.status in (200, 401, 403),
                "advice": "发现受关注端点暴露，请核对组件版本是否已升级至官方安全补丁。",
            }
    except urllib.error.HTTPError as e:
        return {"target": url, "status": e.code, "exposed": e.code in (401, 403), "advice": "端点返回受限状态码，建议二次核对内网策略。"}
    except Exception as exc:
        return {"target": url, "status": 0, "exposed": False, "error": str(exc)}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe exposure audit for ${cveId}")
    parser.add_argument("-u", "--url", required=True, help="Target base URL, e.g. https://app.example.com")
    args = parser.parse_args()
    result = check_target(args.url)
    print(result)
    sys.exit(0)
`,
        explanation: `无害化只读巡检脚本，仅验证 ${endpointPath} 暴露状态与服务指纹，适合批量纳入 CMDB / DevSecOps 资产合规巡检流水线。`,
      };

    case 'nuclei':
    default:
      return {
        title: `${cveId} — Nuclei 无害化指纹与暴露面检测模板`,
        code: `id: ${cveId.toLowerCase()}-safe-detect

info:
  name: ${vendor} ${product} - ${cveId} Safe Exposure Check
  author: vulnhub-ai-studio
  severity: ${severity}
  description: |
    Non-destructive exposure and version fingerprint check for ${cveId} (${cweId}).
  classification:
    cve-id: ${cveId}
    cwe-id: ${cweId}
  tags: cve,${cveId.toLowerCase()},${vendor.toLowerCase().replace(/\s+/g, '-')},exposure,safe-check

http:
  - method: GET
    path:
      - "{{BaseURL}}${endpointPath}"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
          - 401
          - 403
      - type: word
        part: header
        words:
          - "${product.split(' ')[0]}"
        case-insensitive: true`,
        explanation: `该 Nuclei 模板采用只读 GET 请求与响应头指纹匹配机制，安全无害地定位暴露在公网或内网中的 ${vendor} ${product} 实例，便于资产测绘与应急收敛。`,
      };
  }
}

export async function generateSecurityRule({
  cveId,
  aiChannelId,
  ruleType = 'waf_modsec',
  inputPoc = '',
  forceRegenerate = false,
}) {
  const normalizedCveId = cveId ? String(cveId).trim().toUpperCase() : null;

  // Smart PostgreSQL cache hit: reuse existing generated rule for (cve_id, rule_type) unless forceRegenerate or custom inputPoc is given
  if (normalizedCveId && !forceRegenerate && !inputPoc.trim()) {
    const { rows: existing } = await pool.query(
      `SELECT * FROM ai_generated_rules
       WHERE cve_id = $1 AND rule_type = $2
       ORDER BY created_at DESC LIMIT 1`,
      [normalizedCveId, ruleType]
    );
    if (existing.length > 0) {
      return { ...existing[0], reused: true };
    }
  }

  let cve = null;
  if (normalizedCveId) {
    const { rows } = await pool.query('SELECT * FROM vulnerabilities WHERE cve_id = $1', [normalizedCveId]);
    cve = rows[0] || null;
  }

  let channel = null;
  if (aiChannelId) {
    const { rows } = await pool.query('SELECT * FROM ai_channels WHERE id = $1', [aiChannelId]);
    channel = rows[0] || null;
  } else {
    const { rows } = await pool.query('SELECT * FROM ai_channels WHERE is_default = TRUE AND enabled = TRUE LIMIT 1');
    channel = rows[0] || null;
  }

  let mode = 'builtin_engine';
  let result = null;

  // Attempt live OpenAI-compatible LLM call when API key is provided (or Ollama local endpoint)
  const plainKey = decryptSecret(channel?.api_key || '').trim();
  const canCallLive =
    channel &&
    channel.enabled &&
    channel.base_url &&
    (plainKey.length > 0 || channel.provider === 'ollama');

  if (canCallLive) {
    try {
      await assertSafeOutboundUrl(channel.base_url, { allowOllamaLocal: channel.provider === 'ollama' });
      const systemPrompt =
        'You are a senior defensive security engineer. Given vulnerability metadata and an optional technical advisory/PoC snippet, generate ONLY defensive detection, WAF virtual-patching, IDS, SIEM, or non-destructive compliance audit rules/scripts. Never output weaponized exploit payloads. Return strictly valid JSON with keys: "title", "code", "explanation".';
      const userPrompt = JSON.stringify({
        targetRuleType: RULE_TYPE_LABELS[ruleType] || ruleType,
        cve: cve
          ? {
              cve_id: cve.cve_id,
              title: cve.title,
              severity: cve.severity,
              cvss_v3: cve.cvss_v3_score,
              cwe: `${cve.cwe_id} ${cve.cwe_name}`,
              vendor: cve.vendor,
              product: cve.product,
              description: cve.description,
            }
          : { cve_id: cveId || 'CUSTOM' },
        referencePocOrAdvisory: inputPoc.slice(0, 2000),
      });

      const endpoint = `${channel.base_url.replace(/\/+$/, '')}/chat/completions`;
      const headers = { 'Content-Type': 'application/json' };
      if (plainKey) {
        headers.Authorization = `Bearer ${plainKey}`;
      }

      const res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: channel.model_name,
          temperature: channel.temperature ?? 0.2,
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
          response_format: { type: 'json_object' },
        }),
        signal: AbortSignal.timeout(25000),
      });

      if (res.ok) {
        const data = await res.json();
        const content = data?.choices?.[0]?.message?.content;
        if (content) {
          const parsed = JSON.parse(content);
          if (parsed.code) {
            result = {
              title: parsed.title || `${cveId || 'Custom'} — ${RULE_TYPE_LABELS[ruleType] || ruleType}`,
              code: parsed.code,
              explanation: parsed.explanation || '由已配置的 AI 通道实时生成。',
            };
            mode = 'live_ai';
          }
        }
      }
    } catch (err) {
      console.log(`[AI Engine] Live provider call failed, using builtin defensive synthesizer: ${err.message}`);
    }
  }

  if (!result) {
    result = buildDefensiveFallback({ cve, ruleType, inputPoc });
  }

  const ruleId = `rule_${Date.now()}_${Math.floor(Math.random() * 1000)}`;
  const { rows: inserted } = await pool.query(
    `INSERT INTO ai_generated_rules (id, cve_id, ai_channel_id, rule_type, title, input_poc, generated_code, explanation, mode)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     RETURNING *`,
    [
      ruleId,
      cve?.cve_id || cveId || null,
      channel?.id || null,
      ruleType,
      result.title,
      inputPoc || null,
      result.code,
      result.explanation,
      mode,
    ]
  );

  return inserted[0];
}
