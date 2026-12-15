import os
import re
from typing import Any

import httpx

EDR_API_URL = os.environ.get("EDR_API_URL", "http://edr:8088").rstrip("/")


async def _edr_get(path: str, params: dict[str, Any] | None = None, timeout: float = 8.0) -> Any:
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(f"{EDR_API_URL}{path}", params=params)
        resp.raise_for_status()
        return resp.json()


async def _edr_post(path: str, payload: dict[str, Any] | None = None, timeout: float = 30.0) -> Any:
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(f"{EDR_API_URL}{path}", json=payload or {})
        resp.raise_for_status()
        return resp.json()


def _extract_keywords(cve_id: str | None, title: str | None, product: str | None) -> list[str]:
    kws: list[str] = []
    if cve_id:
        kws.append(cve_id.strip().upper())
    if product and product.strip():
        kws.append(product.strip().lower())
    if title:
        for tok in re.findall(r"[A-Za-z][A-Za-z0-9._-]{2,}", title):
            low = tok.lower()
            if low not in (
                "the", "and", "for", "with", "from", "that", "this", "remote", "code", "execution",
                "vulnerability", "allows", "before", "after", "via", "improper", "denial", "service",
                "privilege", "escalation", "buffer", "overflow", "injection", "partial", "disclosure",
                "information", "corruption", "potential", "arbitrary", "file", "path", "traversal",
            ):
                if low not in kws:
                    kws.append(low)
    return kws[:10]


async def fetch_edr_impact_for_incident(
    *,
    cve_id: str | None,
    title: str | None,
    product: str | None = None,
) -> dict[str, Any]:
    """Query live EDR server for vulnerabilities, impacted hosts, exposures & remediation jobs."""
    try:
        overview = await _edr_get("/api/overview")
        vulns_res = await _edr_get("/api/vulns", params={"limit": 200})
        hosts_res = await _edr_get("/api/hosts", params={"page_size": 100})
        exposures_res = await _edr_get("/api/exposures")
        jobs_res = await _edr_get("/api/vulns/jobs")
    except Exception as exc:
        return {
            "connected": False,
            "error": str(exc),
            "overview": None,
            "matched_vulns": [],
            "matched_hosts": [],
            "exposures": [],
            "recent_jobs": [],
        }

    cve_upper = (cve_id or "").strip().upper()
    kws = _extract_keywords(cve_id, title, product)

    all_vulns = vulns_res.get("items") or vulns_res.get("vulns") or (vulns_res if isinstance(vulns_res, list) else [])
    matched_vulns: list[dict[str, Any]] = []
    for v in all_vulns:
        blob = " ".join(
            str(v.get(k) or "")
            for k in ("cve", "cves", "rule_id", "title", "name", "product", "component", "package", "description")
        ).lower()
        if (cve_upper and cve_upper.lower() in blob) or any(k in blob for k in kws if len(k) >= 3):
            matched_vulns.append(v)

    # Fetch detailed impacted hosts for matched vulnerabilities
    impacted_hosts_map: dict[str, dict[str, Any]] = {}
    for mv in matched_vulns[:8]:
        rid = mv.get("rule_id") or mv.get("id")
        if not rid:
            continue
        try:
            vdetail = await _edr_get(f"/api/vulns/{rid}")
            hits = vdetail.get("hosts") or vdetail.get("hits") or vdetail.get("affected_hosts") or []
            for h in hits:
                hkey = str(h.get("host_id") or h.get("ip") or h.get("hostname") or rid)
                if hkey not in impacted_hosts_map:
                    impacted_hosts_map[hkey] = {
                        "host_id": h.get("host_id") or h.get("id") or "",
                        "hit_id": h.get("hit_id") or h.get("id") or "",
                        "rule_id": rid,
                        "hostname": h.get("hostname") or h.get("host") or hkey,
                        "ip": h.get("ip") or h.get("ip_address") or "",
                        "os": h.get("os") or h.get("os_name") or "",
                        "component": h.get("component") or h.get("software") or mv.get("product") or mv.get("name") or "",
                        "version": h.get("version") or "",
                        "pid": h.get("pid"),
                        "ports": h.get("ports") or h.get("port") or "",
                        "severity": h.get("severity") or mv.get("severity") or "high",
                        "fixable": bool(mv.get("fixable") or h.get("fixable")),
                        "status": h.get("status") or "open",
                        "public_exposed": bool(h.get("public") or h.get("is_public") or h.get("scope") == "internet"),
                    }
        except Exception:
            pass

    # Also match software across hosts if no specific EDR rule matched yet
    all_hosts = hosts_res.get("items") or hosts_res.get("hosts") or (hosts_res if isinstance(hosts_res, list) else [])
    if not impacted_hosts_map and kws:
        try:
            sw_res = await _edr_get("/api/software")
            sw_items = sw_res.get("items") or sw_res.get("software") or (sw_res if isinstance(sw_res, list) else [])
            for sw in sw_items:
                sname = str(sw.get("name") or sw.get("software") or "").lower()
                if any(k == sname or (len(k) >= 4 and k in sname) for k in kws):
                    sh_res = await _edr_get("/api/software/hosts", params={"name": sw.get("name") or sw.get("software")})
                    sh_items = sh_res.get("items") or sh_res.get("hosts") or (sh_res if isinstance(sh_res, list) else [])
                    for h in sh_items:
                        hkey = str(h.get("host_id") or h.get("ip") or h.get("hostname"))
                        if hkey not in impacted_hosts_map:
                            impacted_hosts_map[hkey] = {
                                "host_id": h.get("host_id") or h.get("id") or "",
                                "hit_id": "",
                                "rule_id": "",
                                "hostname": h.get("hostname") or hkey,
                                "ip": h.get("ip") or "",
                                "os": h.get("os") or "",
                                "component": sw.get("name") or sw.get("software") or "",
                                "version": h.get("version") or "",
                                "pid": h.get("pid"),
                                "ports": h.get("ports") or "",
                                "severity": "high",
                                "fixable": False,
                                "status": "discovered",
                                "public_exposed": bool(h.get("public") or h.get("is_public")),
                            }
        except Exception:
            pass

    jobs = jobs_res.get("items") or jobs_res.get("jobs") or (jobs_res if isinstance(jobs_res, list) else [])
    exp_items = exposures_res.get("items") or exposures_res.get("exposures") or (exposures_res if isinstance(exposures_res, list) else [])
    return {
        "connected": True,
        "overview": overview,
        "total_edr_hosts": len(all_hosts),
        "matched_vulns": matched_vulns[:20],
        "matched_hosts": list(impacted_hosts_map.values()),
        "exposures": exp_items[:20],
        "recent_jobs": jobs[:10],
    }


async def trigger_edr_scan() -> dict[str, Any]:
    return await _edr_post("/api/vulns/scan")


async def trigger_edr_fix(rule_ids: list[str] | None = None, hit_ids: list[str] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if rule_ids:
        payload["rule_ids"] = rule_ids
    if hit_ids:
        payload["hit_ids"] = hit_ids
    return await _edr_post("/api/vulns/fix", payload)


async def trigger_edr_rollback(job_id: str) -> dict[str, Any]:
    return await _edr_post("/api/vulns/rollback", {"job_id": job_id})
