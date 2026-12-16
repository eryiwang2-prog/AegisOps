import base64
import ipaddress
import json
import os
import time
import urllib.parse
from datetime import UTC, datetime

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from secops_soar.application.timeline_service import append_timeline
from secops_soar.infrastructure.database import Incident, IncidentWorkOrder, SoarTicketConnector


def validate_safe_outbound_url(raw_url: str, *, enforce_allowlist: bool = False) -> str:
    """Validate outbound HTTP(S) target and block link-local/cloud metadata SSRF endpoints."""
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("未配置目标URL，请先填入真实工单平台 API 地址")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("目标URL必须以 http:// 或 https:// 开头")
    host = parsed.hostname.lower()
    if host in ("169.254.169.254", "metadata.google.internal", "100.100.100.200"):
        raise ValueError("安全策略拦截：禁止访问云元数据地址")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local:
            raise ValueError("安全策略拦截：禁止访问链路本地地址")
    except ValueError as exc:
        if "安全策略拦截" in str(exc):
            raise
    if enforce_allowlist:
        allow_raw = os.environ.get("SOAR_CALLBACK_ALLOWLIST", "").strip()
        if allow_raw:
            allowed = [a.strip().lower() for a in allow_raw.split(",") if a.strip()]
            if not any(host == a or host.endswith(f".{a}") for a in allowed):
                raise ValueError(f"安全策略拦截：目标域名 {host} 不在 SOAR_CALLBACK_ALLOWLIST 白名单中")
    return url


def _render_vars(template: str, ctx: dict[str, str]) -> str:
    out = template or ""
    for k, v in ctx.items():
        out = out.replace(f"{{{{{k}}}}}", str(v or ""))
    return out


def _build_auth_headers(connector: SoarTicketConnector) -> dict[str, str]:
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if isinstance(connector.custom_headers_json, dict):
        for k, v in connector.custom_headers_json.items():
            if k:
                headers[str(k)] = str(v)
    auth_type = (connector.auth_type or "bearer").lower().strip()
    secret = (connector.auth_secret or "").strip()
    username = (connector.auth_username or "").strip()
    if auth_type == "bearer" and secret:
        headers["Authorization"] = f"Bearer {secret}"
    elif auth_type == "basic" and (username or secret):
        token = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    elif auth_type == "api_key" and secret:
        hdr_name = (connector.auth_header or "X-API-Key").strip() or "X-API-Key"
        headers[hdr_name] = secret
    return headers


def _map_priority(severity: str, priority_override: str = "") -> str:
    if priority_override.strip():
        return priority_override.strip()
    return {
        "critical": "P0 / Highest",
        "high": "P1 / High",
        "medium": "P2 / Medium",
        "low": "P3 / Low",
    }.get((severity or "").lower(), "P2 / Medium")


def _build_ticket_payload(
    connector: SoarTicketConnector,
    incident: Incident,
    work_order: IncidentWorkOrder,
    *,
    priority_override: str = "",
    extra_note: str = "",
) -> dict:
    priority = _map_priority(incident.severity, priority_override)
    due_str = work_order.due_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if work_order.due_at else ""
    note = extra_note.strip() or work_order.note or incident.summary or incident.title

    ctx = {
        "incident_no": incident.incident_no,
        "work_order_no": work_order.work_order_no,
        "cve_id": incident.cve_id or "",
        "title": incident.title,
        "severity": incident.severity,
        "priority": priority,
        "hostname": work_order.hostname,
        "ip_address": work_order.ip_address or "-",
        "business_unit": work_order.business_unit,
        "owner": work_order.owner,
        "component": work_order.component or "",
        "due_at": due_str,
        "project_key": connector.project_key or "SEC",
        "issue_type": connector.issue_type or "Task",
        "note": note,
    }

    if (connector.payload_template or "").strip():
        rendered = _render_vars(connector.payload_template, ctx)
        try:
            parsed = json.loads(rendered)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {"raw_payload": rendered, **ctx}

    plat = (connector.platform or "custom_rest").lower().strip()
    summary = f"[{incident.incident_no}] {incident.cve_id or 'SEC'} {work_order.hostname} - {incident.title}"[:240]
    description = (
        f"AegisOps SOAR Work Order: {work_order.work_order_no}\n"
        f"Incident: {incident.incident_no} ({incident.severity.upper()})\n"
        f"CVE: {incident.cve_id or 'N/A'}\n"
        f"Target Host: {work_order.hostname} ({work_order.ip_address})\n"
        f"Business Unit: {work_order.business_unit}\n"
        f"Assignee: {work_order.owner}\n"
        f"Component: {work_order.component or '-'}\n"
        f"SLA Deadline: {due_str or '-'}\n"
        f"Notes: {note}"
    )

    if plat == "jira":
        jira_prio = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}.get(
            (incident.severity or "").lower(), "High"
        )
        return {
            "fields": {
                "project": {"key": connector.project_key or "SEC"},
                "summary": summary,
                "description": description,
                "issuetype": {"name": connector.issue_type or "Task"},
                "priority": {"name": priority_override.strip() or jira_prio},
                "labels": ["AegisOps", "SOAR", incident.cve_id or "security-incident"],
            }
        }

    if plat == "servicenow":
        urgency = "1" if incident.severity in ("critical", "high") else "2"
        return {
            "short_description": summary,
            "description": description,
            "urgency": urgency,
            "impact": urgency,
            "category": "Security",
            "correlation_id": work_order.work_order_no,
            "assignment_group": work_order.business_unit,
            "assigned_to": work_order.owner,
            "cmdb_ci": work_order.hostname,
        }

    # Feishu Approval / DingTalk OA / ZenTao / Custom REST unified structured contract
    return {
        "source": "AegisOps SOAR",
        "platform": plat,
        "project_key": connector.project_key or "",
        "issue_type": connector.issue_type or "Task",
        "work_order_no": work_order.work_order_no,
        "incident_no": incident.incident_no,
        "cve_id": incident.cve_id or "",
        "title": summary,
        "description": description,
        "severity": incident.severity,
        "priority": priority,
        "hostname": work_order.hostname,
        "ip_address": work_order.ip_address or "-",
        "business_unit": work_order.business_unit,
        "owner": work_order.owner,
        "component": work_order.component or "",
        "due_at": due_str,
        "callback_url": "/soar/api/v1/work-orders/external-callback",
    }


def _extract_ticket_info(data: object, connector: SoarTicketConnector, work_order_no: str) -> tuple[str, str]:
    ticket_id = ""
    ticket_url = ""
    if isinstance(data, dict):
        result_obj = data.get("result") if isinstance(data.get("result"), dict) else {}
        data_obj = data.get("data") if isinstance(data.get("data"), dict) else {}
        for candidate in (
            data.get("key"),
            data.get("ticket_id"),
            data.get("ticket_no"),
            data.get("issue_key"),
            result_obj.get("number"),
            result_obj.get("sys_id"),
            data_obj.get("ticket_id"),
            data_obj.get("instance_code"),
            data_obj.get("id"),
            data.get("id"),
        ):
            if candidate is not None and str(candidate).strip():
                ticket_id = str(candidate).strip()
                break

        for url_cand in (
            data.get("ticket_url"),
            data.get("url"),
            data.get("html_url"),
            data.get("web_url"),
            data_obj.get("url"),
            result_obj.get("link"),
        ):
            if url_cand is not None and str(url_cand).strip().startswith(("http://", "https://")):
                ticket_url = str(url_cand).strip()
                break

        if not ticket_url and connector.platform == "jira" and ticket_id:
            parsed = urllib.parse.urlparse(connector.base_url or "")
            if parsed.scheme and parsed.netloc:
                ticket_url = f"{parsed.scheme}://{parsed.netloc}/browse/{ticket_id}"

    if not ticket_id:
        ticket_id = f"EXT-{work_order_no}"
    return ticket_id[:128], ticket_url[:500]


async def dispatch_work_order_to_itsm(
    session: AsyncSession,
    *,
    connector: SoarTicketConnector,
    incident: Incident,
    work_order: IncidentWorkOrder,
    actor_name: str = "admin",
    priority_override: str = "",
    extra_note: str = "",
) -> dict:
    url = validate_safe_outbound_url(connector.base_url, enforce_allowlist=True)
    headers = _build_auth_headers(connector)
    payload = _build_ticket_payload(
        connector,
        incident,
        work_order,
        priority_override=priority_override,
        extra_note=extra_note,
    )

    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
        ms = int((time.monotonic() - t0) * 1000)
        parsed_body: object = {}
        try:
            parsed_body = resp.json()
        except Exception:
            parsed_body = {}

        if resp.status_code < 400:
            ext_id, ext_url = _extract_ticket_info(parsed_body, connector, work_order.work_order_no)
            work_order.external_ticket_system = connector.name
            work_order.external_ticket_id = ext_id
            work_order.external_ticket_url = ext_url
            work_order.external_sync_status = "synced"
            work_order.external_synced_at = datetime.now(UTC)
            await session.commit()
            await session.refresh(work_order)

            await append_timeline(
                session,
                tenant_id=incident.tenant_id,
                incident_id=incident.id,
                category="remediation",
                action_type="work_order.external_dispatched",
                level="info",
                title=f"工单 {work_order.work_order_no} 已下发至外部工单系统「{connector.name}」",
                summary=f"外部单号：{ext_id} · HTTP {resp.status_code} ({ms}ms)",
                actor={"type": "user", "name": actor_name},
                detail={
                    "work_order_no": work_order.work_order_no,
                    "connector": connector.name,
                    "platform": connector.platform,
                    "external_ticket_id": ext_id,
                    "external_ticket_url": ext_url,
                    "http_status": resp.status_code,
                },
            )
            return {
                "ok": True,
                "external_ticket_id": ext_id,
                "external_ticket_url": ext_url,
                "http_status": resp.status_code,
                "duration_ms": ms,
                "detail": f"[{connector.platform}] {connector.name} -> {ext_id} (HTTP {resp.status_code})",
            }

        work_order.external_ticket_system = connector.name
        work_order.external_sync_status = "failed"
        await session.commit()
        err_detail = f"HTTP {resp.status_code}: {resp.text[:200]}"
        return {"ok": False, "http_status": resp.status_code, "duration_ms": ms, "error": err_detail}
    except Exception as exc:
        work_order.external_ticket_system = connector.name
        work_order.external_sync_status = "failed"
        await session.commit()
        return {"ok": False, "http_status": 0, "duration_ms": int((time.monotonic() - t0) * 1000), "error": str(exc)[:240]}


async def test_ticket_connector(connector: SoarTicketConnector) -> dict:
    url = validate_safe_outbound_url(connector.base_url, enforce_allowlist=True)
    headers = _build_auth_headers(connector)
    parsed = urllib.parse.urlparse(url)
    probe_url = url
    if connector.platform == "jira" and parsed.scheme and parsed.netloc:
        probe_url = f"{parsed.scheme}://{parsed.netloc}/rest/api/2/myself"
    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(probe_url, headers=headers)
        ms = int((time.monotonic() - t0) * 1000)
        ok = resp.status_code < 500 and resp.status_code not in (401, 403)
        return {
            "ok": ok,
            "http_status": resp.status_code,
            "latency_ms": ms,
            "message": f"GET {probe_url} -> HTTP {resp.status_code} ({ms}ms)",
        }
    except Exception as exc:
        return {
            "ok": False,
            "http_status": 0,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "message": f"连接失败：{str(exc)[:200]}",
        }
