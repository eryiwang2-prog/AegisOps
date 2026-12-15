#!/usr/bin/env python3
"""
AegisOps — 100% Real Multi-Source Ingestion Engine (Zero API Key, Zero Fake Data)
Sources:
  1. CVEProject/cvelistV5 (Full Master Table, 1999 - present, via GitHub Release ZIP + Delta)
  2. CISA KEV (Known Exploited Vulnerabilities JSON)
  3. FIRST EPSS (Daily EPSS CSV.GZ)
  4. Exploit-DB (GitLab files_exploits.csv)
  5. Nuclei Templates (projectdiscovery/nuclei-templates cves.json)
  6. PoC-in-GitHub (nomi-sec/PoC-in-GitHub Git shallow clone)
  7. Google OSV (GCS static ecosystem all.zip files)
"""
import argparse
import csv
import gzip
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
FEED_DIR = ROOT_DIR / "data" / "feeds"
FEED_DIR.mkdir(parents=True, exist_ok=True)

PG_CONTAINER = os.environ.get("PG_CONTAINER", "vulnhub-postgres")
PG_USER = os.environ.get("POSTGRES_USER", "vulnhub")
PG_DB = os.environ.get("POSTGRES_DB", "vulnhub")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def run_psql(sql: str, stdin_bytes: bytes = None) -> str:
    cmd = [
        "docker", "exec", "-i", PG_CONTAINER,
        "psql", "-v", "ON_ERROR_STOP=1", "-U", PG_USER, "-d", PG_DB,
        "-c", sql,
    ]
    res = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise RuntimeError(f"psql failed:\n{res.stderr.decode('utf-8', errors='replace')}")
    return res.stdout.decode("utf-8", errors="replace")


def download_file(url: str, dest: Path, force: bool = False):
    if dest.exists() and dest.stat().st_size > 100 and not force:
        print(f"  [Cache] Using existing {dest.name} ({dest.stat().st_size / 1048576:.1f} MB)")
        return
    print(f"  [Download] {url} -> {dest.name}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    cmd = ["curl", "-L", "--fail", "--silent", "--show-error", "--retry", "3", "-o", str(tmp), url]
    subprocess.run(cmd, check=True)
    tmp.rename(dest)
    print(f"  [Done] {dest.name} ({dest.stat().st_size / 1048576:.1f} MB)")


def sanitize(val) -> str:
    if val is None:
        return ""
    s = str(val).replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
    return s


CRIT_CWES = {"CWE-78", "CWE-94", "CWE-502", "CWE-287", "CWE-306", "CWE-787", "CWE-434"}
HIGH_CWES = {"CWE-89", "CWE-22", "CWE-918", "CWE-269", "CWE-416", "CWE-611", "CWE-285", "CWE-862", "CWE-863", "CWE-125"}
LOW_CWES = {"CWE-200", "CWE-601", "CWE-532", "CWE-209", "CWE-1021"}
CRIT_TEXT_RE = re.compile(r"(remote code execution|\bRCE\b|command injection|unauthenticated|buffer overflow|deserialization|arbitrary code|use[- ]after[- ]free|heap overflow|stack overflow)", re.IGNORECASE)
HIGH_TEXT_RE = re.compile(r"(sql injection|privilege escalation|path traversal|ssrf|xxe|arbitrary file|auth.*bypass|out-of-bounds|memory corruption|elevation of privilege|null pointer|denial of service)", re.IGNORECASE)
LOW_TEXT_RE = re.compile(r"(information disclosure|open redirect|cleartext|clickjacking|sensitive information|leak|exposure)", re.IGNORECASE)


def map_severity(score, raw_label, cwe_id=None, text=""):
    if raw_label:
        u = str(raw_label).upper().strip()
        if u in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            return u
    if score is not None:
        try:
            f = float(score)
            if f >= 9.0:
                return "CRITICAL"
            if f >= 7.0:
                return "HIGH"
            if f >= 4.0:
                return "MEDIUM"
            if f > 0:
                return "LOW"
        except Exception:
            pass
    # Preliminary severity inference for Pre-NVD records awaiting CVSS scoring
    if (cwe_id in CRIT_CWES) or (text and CRIT_TEXT_RE.search(text)):
        return "CRITICAL"
    if (cwe_id in HIGH_CWES) or (text and HIGH_TEXT_RE.search(text)):
        return "HIGH"
    if (cwe_id in LOW_CWES) or (text and LOW_TEXT_RE.search(text)):
        return "LOW"
    return "MEDIUM"


def parse_cve_v5_json(raw_bytes: bytes):
    try:
        data = json.loads(raw_bytes)
    except Exception:
        return None

    meta = data.get("cveMetadata") or {}
    cve_id = (meta.get("cveId") or "").strip().upper()
    if not cve_id.startswith("CVE-"):
        return None

    state_raw = (meta.get("state") or "PUBLISHED").upper()
    if state_raw == "REJECTED":
        return None

    containers = data.get("containers") or {}
    cna = containers.get("cna") or {}
    adp_list = containers.get("adp") or []
    if not isinstance(adp_list, list):
        adp_list = []

    # Descriptions
    descs = cna.get("descriptions") or []
    desc_text = ""
    for d in descs:
        if isinstance(d, dict) and str(d.get("lang", "")).lower().startswith("en") and d.get("value"):
            desc_text = d["value"]
            break
    if not desc_text and descs and isinstance(descs[0], dict):
        desc_text = descs[0].get("value") or ""

    # Vendor & Product
    affected = cna.get("affected") or []
    vendor, product = "Unknown", "Unknown"
    is_solvable = 0
    if isinstance(affected, list) and affected:
        first = affected[0] if isinstance(affected[0], dict) else {}
        v = first.get("vendor")
        p = first.get("product")
        if v and str(v).lower() not in ("n/a", "unspecified", "unknown"):
            vendor = str(v)[:120]
        if p and str(p).lower() not in ("n/a", "unspecified", "unknown"):
            product = str(p)[:140]
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            for ver in (aff.get("versions") or []):
                if isinstance(ver, dict) and (ver.get("lessThan") or ver.get("lessThanOrEqual") or ver.get("status") == "unaffected"):
                    is_solvable = 1
                    break
            if is_solvable:
                break

    title = sanitize(cna.get("title"))
    if not title:
        if vendor != "Unknown" or product != "Unknown":
            title = f"{vendor} {product}".strip()
            if desc_text:
                title = f"{title} — {sanitize(desc_text)[:110]}"
        elif desc_text:
            title = sanitize(desc_text)[:140]
    if not title:
        title = f"{cve_id} Vulnerability"

    # Metrics (CVSS v3.1 / v3.0 / v4.0 / v2.0)
    all_metrics = []
    if isinstance(cna.get("metrics"), list):
        all_metrics.extend(cna["metrics"])
    for adp in adp_list:
        if isinstance(adp, dict) and isinstance(adp.get("metrics"), list):
            all_metrics.extend(adp["metrics"])

    cvss3, cvss3_vec, cvss2, cvss2_vec, raw_sev = None, None, None, None, None
    for m in all_metrics:
        if not isinstance(m, dict):
            continue
        v3 = m.get("cvssV3_1") or m.get("cvssV3_0") or m.get("cvssV4_0")
        if isinstance(v3, dict) and cvss3 is None:
            bs = v3.get("baseScore")
            if isinstance(bs, (int, float)):
                cvss3 = round(float(bs), 1)
            cvss3_vec = v3.get("vectorString")
            raw_sev = raw_sev or v3.get("baseSeverity")
        v2 = m.get("cvssV2_0")
        if isinstance(v2, dict) and cvss2 is None:
            bs2 = v2.get("baseScore")
            if isinstance(bs2, (int, float)):
                cvss2 = round(float(bs2), 1)
            cvss2_vec = v2.get("vectorString")

    # CWE (parsed before severity so Pre-NVD records can infer preliminary severity from CWE + description)
    cwe_id, cwe_name = None, None
    prob_types = []
    if isinstance(cna.get("problemTypes"), list):
        prob_types.extend(cna["problemTypes"])
    for adp in adp_list:
        if isinstance(adp, dict) and isinstance(adp.get("problemTypes"), list):
            prob_types.extend(adp["problemTypes"])
    for pt in prob_types:
        if not isinstance(pt, dict):
            continue
        for d in (pt.get("descriptions") or []):
            if not isinstance(d, dict):
                continue
            cid = d.get("cweId")
            cdesc = d.get("description") or ""
            if cid:
                cwe_id = str(cid)[:24]
                cwe_name = str(cdesc or cid)[:140]
                break
            m_cwe = re.search(r"CWE-\d+", cdesc)
            if m_cwe:
                cwe_id = m_cwe.group(0)
                cwe_name = str(cdesc)[:140]
                break
        if cwe_id:
            break

    severity = map_severity(cvss3 if cvss3 is not None else cvss2, raw_sev, cwe_id=cwe_id, text=f"{title} {desc_text[:400]}")

    # Dates
    pub_raw = meta.get("datePublished") or meta.get("dateReserved") or ""
    upd_raw = meta.get("dateUpdated") or pub_raw
    if len(pub_raw) >= 10 and pub_raw[4] == "-":
        pub_date = pub_raw[:10]
    else:
        yr = cve_id.split("-")[1]
        pub_date = f"{yr}-01-01"
    upd_date = upd_raw[:10] if (len(upd_raw) >= 10 and upd_raw[4] == "-") else pub_date

    # State (PRE_NVD if published without CVSS yet)
    state = "PRE_NVD" if (cvss3 is None and cvss2 is None) else "PUBLISHED"

    # Remotely exploitable
    is_remote = 0
    if cvss3_vec and "AV:N" in cvss3_vec:
        is_remote = 1
    elif cvss2_vec and "AV:N" in cvss2_vec:
        is_remote = 1

    # References & patch hint
    refs = []
    for r in (cna.get("references") or []):
        if isinstance(r, dict) and r.get("url"):
            refs.append(r["url"])
            tags = r.get("tags") or []
            if any(t in ("patch", "vendor-advisory") for t in tags):
                is_solvable = 1
    refs = refs[:8]

    remediation = (
        "官方已发布安全通告或修复版本，请参考官方链接及时升级并加固。"
        if is_solvable
        else "请关注上游厂商安全通告，及时采取边界防护或缓解措施。"
    )

    return (
        cve_id,
        cve_id.replace("CVE-", "AVD-"),
        sanitize(title)[:240],
        sanitize(desc_text)[:1200],
        severity,
        "" if cvss3 is None else str(cvss3),
        sanitize(cvss3_vec)[:120],
        "" if cvss2 is None else str(cvss2),
        sanitize(cvss2_vec)[:120],
        sanitize(cwe_id),
        sanitize(cwe_name),
        sanitize(vendor),
        sanitize(product),
        "General / CNA",
        pub_date,
        upd_date,
        state,
        str(is_solvable),
        str(is_remote),
        "0",
        "0",
        "",
        "",
        "Unknown",
        "0",
        "0",
        "Unproven",
        "0",
        remediation,
        json.dumps(refs, ensure_ascii=False),
        json.dumps(["CVEProject/cvelistV5"], ensure_ascii=False),
    )


def ingest_cvelist_v5(force_download: bool = False):
    t0 = time.time()
    print("\n=== [Stage 1/7] CVEProject/cvelistV5 Full Real Dataset ===")
    rel_url = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
    req = urllib.request.Request(rel_url, headers={"User-Agent": "AegisOps/1.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        rel = json.loads(resp.read().decode("utf-8"))
    tag = rel.get("tag_name", "latest")
    all_asset = None
    for a in rel.get("assets", []):
        if "all_CVEs_at_midnight" in a.get("name", ""):
            all_asset = a
            break
    if not all_asset:
        raise RuntimeError("Could not find all_CVEs_at_midnight asset in cvelistV5 release")

    outer_zip = FEED_DIR / f"cvelistV5_{tag}.zip"
    download_file(all_asset["browser_download_url"], outer_zip, force=force_download)

    # Clear vulnerabilities table for 100% clean real data import
    print("  [PG] Truncating old synthetic vulnerabilities & staging fresh real CVE table...")
    run_psql("""
        TRUNCATE TABLE poc_evidences, osv_affected, vulnerabilities RESTART IDENTITY CASCADE;
        DROP TABLE IF EXISTS tmp_cves;
        CREATE UNLOGGED TABLE tmp_cves (LIKE vulnerabilities);
    """)

    # Stream outer zip -> inner cves.zip -> all CVE-*.json files -> batched PG COPY
    print("  [Parse & COPY] Streaming all real CVE JSON 5.0 records into PostgreSQL...")
    total = 0
    buf = io.StringIO()
    writer = csv.writer(buf)
    BATCH = 15000

    def flush_batch():
        nonlocal buf, writer
        payload = buf.getvalue().encode("utf-8")
        if not payload:
            return
        run_psql(
            "COPY tmp_cves FROM STDIN WITH (FORMAT csv, NULL '')",
            stdin_bytes=payload,
        )
        buf = io.StringIO()
        writer = csv.writer(buf)

    with zipfile.ZipFile(outer_zip, "r") as zouter:
        inner_names = [n for n in zouter.namelist() if n.endswith(".zip")]
        if inner_names:
            with zouter.open(inner_names[0]) as inner_stream:
                inner_bytes = io.BytesIO(inner_stream.read())
            with zipfile.ZipFile(inner_bytes, "r") as zinner:
                for name in zinner.namelist():
                    if not name.endswith(".json") or "/CVE-" not in name:
                        continue
                    row = parse_cve_v5_json(zinner.read(name))
                    if row:
                        writer.writerow(row)
                        total += 1
                        if total % BATCH == 0:
                            flush_batch()
                            print(f"    -> Ingested {total:,} real CVEs ({time.time() - t0:.1f}s)...")
        else:
            for name in zouter.namelist():
                if not name.endswith(".json") or "CVE-" not in name:
                    continue
                row = parse_cve_v5_json(zouter.read(name))
                if row:
                    writer.writerow(row)
                    total += 1
                    if total % BATCH == 0:
                        flush_batch()
                        print(f"    -> Ingested {total:,} real CVEs ({time.time() - t0:.1f}s)...")

    flush_batch()
    print(f"  [PG] Merging {total:,} real CVEs from staging into vulnerabilities...")
    run_psql("""
        INSERT INTO vulnerabilities SELECT DISTINCT ON (cve_id) * FROM tmp_cves
        ON CONFLICT (cve_id) DO NOTHING;
        DROP TABLE tmp_cves;
        UPDATE sync_sources SET record_count = (SELECT COUNT(*)::int FROM vulnerabilities), last_sync_at = NOW(), status = 'SYNCED' WHERE id = 'cvelistV5';
    """)
    print(f"  [OK] Stage 1 complete: {total:,} real CVEs loaded in {time.time() - t0:.1f}s.")


def ingest_cisa_kev():
    t0 = time.time()
    print("\n=== [Stage 2/7] CISA KEV (Known Exploited Vulnerabilities) ===")
    dest = FEED_DIR / "cisa_kev.json"
    download_file(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        dest,
        force=True,
    )
    data = json.loads(dest.read_text(encoding="utf-8"))
    vulns = data.get("vulnerabilities", [])

    buf = io.StringIO()
    w = csv.writer(buf)
    for v in vulns:
        cid = (v.get("cveID") or "").strip().upper()
        if not cid:
            continue
        w.writerow([
            cid,
            sanitize(v.get("dateAdded")),
            sanitize(v.get("dueDate")),
            sanitize(v.get("knownRansomwareCampaignUse") or "Unknown"),
            sanitize(v.get("vulnerabilityName") or v.get("shortDescription"))[:200],
            sanitize(v.get("requiredAction"))[:400],
        ])

    run_psql("""
        DROP TABLE IF EXISTS tmp_kev;
        CREATE UNLOGGED TABLE tmp_kev (
            cve_id TEXT, date_added TEXT, due_date TEXT, ransomware TEXT, title TEXT, action TEXT
        );
    """)
    run_psql("COPY tmp_kev FROM STDIN WITH (FORMAT csv, NULL '')", stdin_bytes=buf.getvalue().encode("utf-8"))
    run_psql("""
        UPDATE vulnerabilities v
        SET is_kev = 1,
            kev_date_added = k.date_added,
            kev_due_date = k.due_date,
            kev_ransomware = k.ransomware,
            has_public_exploit = 1,
            exploit_maturity = 'Exploited in Wild',
            remediation = CASE WHEN k.action <> '' THEN k.action ELSE v.remediation END,
            sources_json = CASE WHEN NOT (v.sources_json @> '["CISA KEV"]'::jsonb) THEN v.sources_json || '["CISA KEV"]'::jsonb ELSE v.sources_json END
        FROM tmp_kev k
        WHERE v.cve_id = k.cve_id;

        DELETE FROM poc_evidences WHERE source = 'CISA KEV';
        INSERT INTO poc_evidences (cve_id, source, tier, ref_id, title, url, stars, verified, snippet, created_at)
        SELECT k.cve_id, 'CISA KEV', 1, k.cve_id,
               'CISA KEV — ' || COALESCE(NULLIF(k.title, ''), k.cve_id),
               'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
               0, 1,
               'Known Ransomware: ' || COALESCE(k.ransomware, 'Unknown') || ' | Due: ' || COALESCE(k.due_date, '-') || E'\n' || COALESCE(k.action, ''),
               k.date_added
        FROM tmp_kev k
        JOIN vulnerabilities v ON v.cve_id = k.cve_id;

        UPDATE sync_sources SET record_count = (SELECT COUNT(*)::int FROM tmp_kev), last_sync_at = NOW(), status = 'SYNCED' WHERE id = 'cisa_kev';
        DROP TABLE tmp_kev;
    """)
    print(f"  [OK] Stage 2 complete: {len(vulns):,} real CISA KEV entries applied in {time.time() - t0:.1f}s.")


def ingest_first_epss():
    t0 = time.time()
    print("\n=== [Stage 3/7] FIRST EPSS (Real Daily Exploit Probability) ===")
    dest = FEED_DIR / "epss_scores-current.csv.gz"
    download_file("https://epss.cyentia.com/epss_scores-current.csv.gz", dest, force=True)

    buf = io.StringIO()
    w = csv.writer(buf)
    cnt = 0
    with gzip.open(dest, "rt", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.startswith("#") or line.startswith("cve,"):
                continue
            parts = line.strip().split(",")
            if len(parts) >= 3 and parts[0].startswith("CVE-"):
                w.writerow([parts[0].upper(), parts[1], parts[2]])
                cnt += 1

    run_psql("""
        DROP TABLE IF EXISTS tmp_epss;
        CREATE UNLOGGED TABLE tmp_epss (cve_id TEXT, epss REAL, percentile REAL);
    """)
    run_psql("COPY tmp_epss FROM STDIN WITH (FORMAT csv)", stdin_bytes=buf.getvalue().encode("utf-8"))
    run_psql("""
        CREATE INDEX idx_tmp_epss_cve ON tmp_epss(cve_id);
        UPDATE vulnerabilities v
        SET epss_score = e.epss,
            epss_percentile = e.percentile,
            sources_json = CASE WHEN NOT (v.sources_json @> '["FIRST EPSS"]'::jsonb) THEN v.sources_json || '["FIRST EPSS"]'::jsonb ELSE v.sources_json END
        FROM tmp_epss e
        WHERE v.cve_id = e.cve_id;

        UPDATE sync_sources SET record_count = (SELECT COUNT(*)::int FROM tmp_epss), last_sync_at = NOW(), status = 'SYNCED' WHERE id = 'first_epss';
        DROP TABLE tmp_epss;
    """)
    print(f"  [OK] Stage 3 complete: {cnt:,} real FIRST EPSS scores applied in {time.time() - t0:.1f}s.")


def ingest_exploit_db():
    t0 = time.time()
    print("\n=== [Stage 4/7] Exploit-DB (Real Verified Exploits CSV) ===")
    dest = FEED_DIR / "files_exploits.csv"
    download_file("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", dest, force=True)

    buf = io.StringIO()
    w = csv.writer(buf)
    cnt = 0
    seen = set()
    with open(dest, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            codes = row.get("codes") or ""
            cves = set(m.upper() for m in CVE_RE.findall(codes))
            if not cves:
                continue
            edb_id = (row.get("id") or "").strip()
            title = sanitize(row.get("description"))[:220]
            date_pub = sanitize(row.get("date_published"))[:10]
            verified = "1" if str(row.get("verified", "0")).strip() == "1" else "0"
            for cid in cves:
                key = (cid, edb_id)
                if key in seen:
                    continue
                seen.add(key)
                w.writerow([
                    cid, "Exploit-DB", "2", f"EDB-{edb_id}",
                    title or f"Exploit-DB #{edb_id}",
                    f"https://www.exploit-db.com/exploits/{edb_id}",
                    "0", verified, f"searchsploit -m {edb_id}", date_pub,
                ])
                cnt += 1

    run_psql("""
        DROP TABLE IF EXISTS tmp_edb;
        CREATE UNLOGGED TABLE tmp_edb (
            cve_id TEXT, source TEXT, tier INT, ref_id TEXT, title TEXT, url TEXT,
            stars INT, verified INT, snippet TEXT, created_at TEXT
        );
    """)
    run_psql("COPY tmp_edb FROM STDIN WITH (FORMAT csv, NULL '')", stdin_bytes=buf.getvalue().encode("utf-8"))
    run_psql("""
        DELETE FROM poc_evidences WHERE source = 'Exploit-DB';
        INSERT INTO poc_evidences (cve_id, source, tier, ref_id, title, url, stars, verified, snippet, created_at)
        SELECT e.* FROM tmp_edb e JOIN vulnerabilities v ON v.cve_id = e.cve_id;

        UPDATE vulnerabilities v
        SET has_public_exploit = 1,
            exploit_maturity = CASE WHEN v.is_kev = 1 THEN 'Exploited in Wild' ELSE 'Weaponized / Nuclei' END,
            sources_json = CASE WHEN NOT (v.sources_json @> '["Exploit-DB"]'::jsonb) THEN v.sources_json || '["Exploit-DB"]'::jsonb ELSE v.sources_json END
        WHERE EXISTS (SELECT 1 FROM tmp_edb e WHERE e.cve_id = v.cve_id);

        UPDATE sync_sources SET record_count = (SELECT COUNT(*)::int FROM poc_evidences WHERE source = 'Exploit-DB'), last_sync_at = NOW(), status = 'SYNCED' WHERE id = 'exploit_db';
        DROP TABLE tmp_edb;
    """)
    print(f"  [OK] Stage 4 complete: {cnt:,} real Exploit-DB CVE mappings loaded in {time.time() - t0:.1f}s.")


def ingest_nuclei():
    t0 = time.time()
    print("\n=== [Stage 5/7] Nuclei Templates (Real cves.json) ===")
    dest = FEED_DIR / "nuclei_cves.json"
    download_file("https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json", dest, force=True)

    buf = io.StringIO()
    w = csv.writer(buf)
    cnt = 0
    seen = set()
    with open(dest, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            tid = (obj.get("ID") or obj.get("id") or "").strip().upper()
            m = CVE_RE.search(tid)
            if not m:
                continue
            cid = m.group(0).upper()
            fpath = sanitize(obj.get("file_path") or f"http/cves/{cid}.yaml")
            if (cid, fpath) in seen:
                continue
            seen.add((cid, fpath))
            name = sanitize((obj.get("Info") or obj.get("info") or {}).get("Name") or (obj.get("Info") or obj.get("info") or {}).get("name") or f"Nuclei Template {cid}")[:220]
            url = f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{fpath.lstrip('/')}"
            w.writerow([
                cid, "Nuclei", "2", f"{cid}.yaml", name, url,
                "0", "1", f"nuclei -t {fpath} -u https://target.example.com", "",
            ])
            cnt += 1

    run_psql("""
        DROP TABLE IF EXISTS tmp_nuclei;
        CREATE UNLOGGED TABLE tmp_nuclei (
            cve_id TEXT, source TEXT, tier INT, ref_id TEXT, title TEXT, url TEXT,
            stars INT, verified INT, snippet TEXT, created_at TEXT
        );
    """)
    run_psql("COPY tmp_nuclei FROM STDIN WITH (FORMAT csv, NULL '')", stdin_bytes=buf.getvalue().encode("utf-8"))
    run_psql("""
        DELETE FROM poc_evidences WHERE source = 'Nuclei';
        INSERT INTO poc_evidences (cve_id, source, tier, ref_id, title, url, stars, verified, snippet, created_at)
        SELECT n.* FROM tmp_nuclei n JOIN vulnerabilities v ON v.cve_id = n.cve_id;

        UPDATE vulnerabilities v
        SET has_public_exploit = 1,
            exploit_maturity = CASE WHEN v.is_kev = 1 THEN 'Exploited in Wild' ELSE 'Weaponized / Nuclei' END,
            sources_json = CASE WHEN NOT (v.sources_json @> '["Nuclei Templates"]'::jsonb) THEN v.sources_json || '["Nuclei Templates"]'::jsonb ELSE v.sources_json END
        WHERE EXISTS (SELECT 1 FROM tmp_nuclei n WHERE n.cve_id = v.cve_id);

        UPDATE sync_sources SET record_count = (SELECT COUNT(*)::int FROM poc_evidences WHERE source = 'Nuclei'), last_sync_at = NOW(), status = 'SYNCED' WHERE id = 'nuclei';
        DROP TABLE tmp_nuclei;
    """)
    print(f"  [OK] Stage 5 complete: {cnt:,} real Nuclei templates loaded in {time.time() - t0:.1f}s.")


def ingest_poc_github():
    t0 = time.time()
    print("\n=== [Stage 6/7] PoC-in-GitHub (Real Git Shallow Sync) ===")
    repo_dir = FEED_DIR / "PoC-in-GitHub"
    if (repo_dir / ".git").exists():
        print("  [Git] Pulling latest PoC-in-GitHub...")
        subprocess.run(["git", "-C", str(repo_dir), "pull", "--ff-only"], check=False)
    else:
        print("  [Git] Shallow cloning nomi-sec/PoC-in-GitHub...")
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/nomi-sec/PoC-in-GitHub.git", str(repo_dir)],
            check=True,
        )

    buf = io.StringIO()
    w = csv.writer(buf)
    cnt = 0
    for jf in repo_dir.glob("*/*.json"):
        cid = jf.stem.upper()
        if not cid.startswith("CVE-"):
            continue
        try:
            repos = json.loads(jf.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(repos, list):
            continue
        # Keep top 5 starred repos per CVE for crisp UI & fast DB
        repos.sort(key=lambda r: int(r.get("stargazers_count") or 0), reverse=True)
        for r in repos[:5]:
            full_name = sanitize(r.get("full_name"))
            html_url = sanitize(r.get("html_url"))
            desc = sanitize(r.get("description") or f"{cid} GitHub PoC Repository")[:220]
            stars = int(r.get("stargazers_count") or 0)
            created = sanitize(r.get("created_at"))[:10]
            w.writerow([
                cid, "PoC-in-GitHub", "3", full_name or cid, desc, html_url,
                str(stars), "0", f"git clone {html_url}.git", created,
            ])
            cnt += 1

    run_psql("""
        DROP TABLE IF EXISTS tmp_ghpoc;
        CREATE UNLOGGED TABLE tmp_ghpoc (
            cve_id TEXT, source TEXT, tier INT, ref_id TEXT, title TEXT, url TEXT,
            stars INT, verified INT, snippet TEXT, created_at TEXT
        );
    """)
    run_psql("COPY tmp_ghpoc FROM STDIN WITH (FORMAT csv, NULL '')", stdin_bytes=buf.getvalue().encode("utf-8"))
    run_psql("""
        DELETE FROM poc_evidences WHERE source = 'PoC-in-GitHub';
        INSERT INTO poc_evidences (cve_id, source, tier, ref_id, title, url, stars, verified, snippet, created_at)
        SELECT g.* FROM tmp_ghpoc g JOIN vulnerabilities v ON v.cve_id = g.cve_id;

        UPDATE vulnerabilities v
        SET has_public_exploit = 1,
            exploit_maturity = CASE
                WHEN v.is_kev = 1 THEN 'Exploited in Wild'
                WHEN v.exploit_maturity = 'Weaponized / Nuclei' THEN 'Weaponized / Nuclei'
                ELSE 'Public PoC'
            END,
            sources_json = CASE WHEN NOT (v.sources_json @> '["PoC-in-GitHub"]'::jsonb) THEN v.sources_json || '["PoC-in-GitHub"]'::jsonb ELSE v.sources_json END
        WHERE EXISTS (SELECT 1 FROM tmp_ghpoc g WHERE g.cve_id = v.cve_id);

        UPDATE sync_sources SET record_count = (SELECT COUNT(*)::int FROM poc_evidences WHERE source = 'PoC-in-GitHub'), last_sync_at = NOW(), status = 'SYNCED' WHERE id = 'poc_github';
        DROP TABLE tmp_ghpoc;
    """)
    print(f"  [OK] Stage 6 complete: {cnt:,} real PoC-in-GitHub repos loaded in {time.time() - t0:.1f}s.")


def ingest_osv():
    t0 = time.time()
    print("\n=== [Stage 7/7] Google OSV (Real Ecosystem Version Intervals) ===")
    ecosystems = ["npm", "PyPI", "Go", "Maven", "NuGet", "Packagist", "RubyGems", "crates.io"]
    osv_dir = FEED_DIR / "osv"
    osv_dir.mkdir(parents=True, exist_ok=True)

    run_psql("""
        DROP TABLE IF EXISTS tmp_osv;
        CREATE UNLOGGED TABLE tmp_osv (
            cve_id TEXT, osv_id TEXT, ecosystem TEXT, package_name TEXT,
            introduced_version TEXT, fixed_version TEXT, affected_range TEXT
        );
    """)

    total = 0
    for eco in ecosystems:
        zpath = osv_dir / f"{eco}.zip"
        url = f"https://osv-vulnerabilities.storage.googleapis.com/{urllib.request.quote(eco)}/all.zip"
        try:
            download_file(url, zpath, force=False)
        except Exception as e:
            print(f"  [Skip] {eco}: {e}")
            continue

        buf = io.StringIO()
        w = csv.writer(buf)
        eco_cnt = 0
        with zipfile.ZipFile(zpath, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    obj = json.loads(zf.read(name))
                except Exception:
                    continue
                aliases = obj.get("aliases") or []
                cves = [a.upper() for a in aliases if isinstance(a, str) and a.upper().startswith("CVE-")]
                if not cves:
                    continue
                osv_id = sanitize(obj.get("id"))
                for aff in (obj.get("affected") or [])[:3]:
                    pkg = (aff.get("package") or {}).get("name") or ""
                    if not pkg:
                        continue
                    intro, fixed = "0", "未发布"
                    for rng in (aff.get("ranges") or []):
                        for ev in (rng.get("events") or []):
                            if "introduced" in ev:
                                intro = sanitize(ev["introduced"]) or "0"
                            if "fixed" in ev:
                                fixed = sanitize(ev["fixed"])
                    rng_str = f">= {intro}, < {fixed}" if fixed != "未发布" else f">= {intro}"
                    for cid in cves:
                        w.writerow([cid, osv_id, eco, sanitize(pkg)[:160], intro[:64], fixed[:64], rng_str[:160]])
                        eco_cnt += 1
        if eco_cnt > 0:
            run_psql("COPY tmp_osv FROM STDIN WITH (FORMAT csv, NULL '')", stdin_bytes=buf.getvalue().encode("utf-8"))
            total += eco_cnt
            print(f"    -> OSV {eco}: {eco_cnt:,} version ranges")

    run_psql("""
        TRUNCATE TABLE osv_affected RESTART IDENTITY;
        INSERT INTO osv_affected (cve_id, osv_id, ecosystem, package_name, introduced_version, fixed_version, affected_range)
        SELECT DISTINCT ON (o.cve_id, o.osv_id, o.package_name, o.affected_range)
               o.cve_id, o.osv_id, o.ecosystem, o.package_name, o.introduced_version, o.fixed_version, o.affected_range
        FROM tmp_osv o JOIN vulnerabilities v ON v.cve_id = o.cve_id;

        UPDATE vulnerabilities v
        SET ecosystem = sub.ecosystem,
            is_solvable = CASE WHEN sub.has_fix = 1 THEN 1 ELSE v.is_solvable END,
            sources_json = CASE WHEN NOT (v.sources_json @> '["Google OSV"]'::jsonb) THEN v.sources_json || '["Google OSV"]'::jsonb ELSE v.sources_json END
        FROM (
            SELECT cve_id, MIN(ecosystem) AS ecosystem,
                   MAX(CASE WHEN fixed_version <> '未发布' THEN 1 ELSE 0 END) AS has_fix
            FROM tmp_osv
            GROUP BY cve_id
        ) sub
        WHERE v.cve_id = sub.cve_id;

        UPDATE sync_sources SET record_count = (SELECT COUNT(*)::int FROM osv_affected), last_sync_at = NOW(), status = 'SYNCED' WHERE id = 'osv';
        DROP TABLE tmp_osv;
    """)
    print(f"  [OK] Stage 7 complete: {total:,} real Google OSV version ranges loaded in {time.time() - t0:.1f}s.")


def finalize_counts():
    print("\n=== [Finalize] Recomputing poc_count & PostgreSQL ANALYZE ===")
    run_psql("""
        UPDATE vulnerabilities v
        SET poc_count = COALESCE(p.cnt, 0)
        FROM (SELECT cve_id, COUNT(*)::int AS cnt FROM poc_evidences GROUP BY cve_id) p
        WHERE v.cve_id = p.cve_id;

        CREATE INDEX IF NOT EXISTS idx_vuln_pub_sev ON vulnerabilities(published_date, severity);
        CREATE INDEX IF NOT EXISTS idx_vuln_upd_sev ON vulnerabilities(updated_date, severity);
        ANALYZE vulnerabilities;
        ANALYZE osv_affected;
        ANALYZE poc_evidences;
    """)
    summary = run_psql("""
        SELECT
          COUNT(*)::int AS total_cves,
          MIN(published_date) AS min_date,
          MAX(published_date) AS max_date,
          SUM(CASE WHEN published_date >= '2026-01-01' THEN 1 ELSE 0 END)::int AS cves_2026,
          SUM(CASE WHEN is_kev = 1 THEN 1 ELSE 0 END)::int AS total_kev,
          SUM(CASE WHEN has_public_exploit = 1 THEN 1 ELSE 0 END)::int AS total_poc,
          (SELECT COUNT(*)::int FROM osv_affected) AS total_osv,
          (SELECT COUNT(*)::int FROM poc_evidences) AS total_poc_rows
        FROM vulnerabilities;
    """)
    print(summary)


def main():
    parser = argparse.ArgumentParser(description="AegisOps Real 7-Source Ingestion")
    parser.add_argument("--stage", default="all", choices=["all", "cvelist", "kev", "epss", "edb", "nuclei", "poc_github", "osv", "finalize"])
    parser.add_argument("--force-download", action="store_true")
    args = parser.parse_args()

    if args.stage in ("all", "cvelist"):
        ingest_cvelist_v5(force_download=args.force_download)
    if args.stage in ("all", "kev"):
        ingest_cisa_kev()
    if args.stage in ("all", "epss"):
        ingest_first_epss()
    if args.stage in ("all", "edb"):
        ingest_exploit_db()
    if args.stage in ("all", "nuclei"):
        ingest_nuclei()
    if args.stage in ("all", "poc_github"):
        ingest_poc_github()
    if args.stage in ("all", "osv"):
        ingest_osv()
    if args.stage in ("all", "finalize"):
        finalize_counts()


if __name__ == "__main__":
    main()
