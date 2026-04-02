#!/usr/bin/env python3
"""
ncscvuln - Offline vulnerability scanner using NCSC-NL CSAF data.

Downloads CSAF advisories from https://vulnerabilities.ncsc.nl/csaf/v2/
and matches them against SBOMs (CycloneDX / SPDX).
"""

import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path


# Lower process priority immediately
try:
    os.nice(19)
except OSError:
    pass

import click
import requests
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, MofNCompleteColumn
from rich.table import Table
from rich.panel import Panel

console = Console()

DEFAULT_DB_DIR = Path.home() / ".ncscvuln"
BASE_URL = "https://vulnerabilities.ncsc.nl/csaf/v2"
INDEX_URL = f"{BASE_URL}/index.txt"
MAX_WORKERS = 4
BATCH_SIZE = 500


# ─── Database ───────────────────────────────────────────────────────────────

def get_db_path(db_dir: Path) -> Path:
    return db_dir / "vulns.db"


def init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS advisories (
            cve TEXT NOT NULL,
            path TEXT NOT NULL,
            title TEXT,
            cvss_score REAL,
            cvss_severity TEXT,
            cvss_vector TEXT,
            description TEXT,
            PRIMARY KEY (cve)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS product_cpe (
            cve TEXT NOT NULL,
            cpe TEXT NOT NULL,
            cpe_prefix TEXT,
            product_id TEXT,
            status TEXT,
            FOREIGN KEY (cve) REFERENCES advisories(cve)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS product_purl (
            cve TEXT NOT NULL,
            purl TEXT NOT NULL,
            name TEXT,
            product_id TEXT,
            status TEXT,
            version_range TEXT,
            FOREIGN KEY (cve) REFERENCES advisories(cve)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS references_tbl (
            cve TEXT NOT NULL,
            url TEXT NOT NULL,
            summary TEXT,
            category TEXT,
            FOREIGN KEY (cve) REFERENCES advisories(cve)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS remediations (
            cve TEXT NOT NULL,
            product_id TEXT,
            category TEXT,
            details TEXT,
            url TEXT,
            FOREIGN KEY (cve) REFERENCES advisories(cve)
        )
    """)
    # Indexes for fast lookup
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cpe_cve ON product_cpe(cpe)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cpe_status ON product_cpe(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_purl_name ON product_purl(name)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_purl_status ON product_purl(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_purl_name_status ON product_purl(name, status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_adv_severity ON advisories(cvss_severity)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_adv_score ON advisories(cvss_score)")
    # CPE prefix column (part:vendor:product) for fast lookups
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cpe_prefix ON product_cpe(cpe_prefix)")
    # Pre-computed vulnerability index for fast SBOM scanning
    conn.execute("""CREATE TABLE IF NOT EXISTS vuln_index (
        eco TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL,
        cve TEXT NOT NULL,
        severity TEXT,
        score REAL,
        fix_version TEXT,
        PRIMARY KEY (eco, name, version, cve)
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vuln_name ON vuln_index(eco, name)")
    conn.commit()
    return conn


def get_indexed_count(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute("SELECT value FROM metadata WHERE key='indexed_count'").fetchone()
        return int(row[0]) if row else 0
    except Exception:
        return 0


# ─── CSAF Parsing ───────────────────────────────────────────────────────────

def parse_csaf(data: dict, path: str) -> list:
    """Parse a single CSAF document into DB-insertable rows."""
    rows = []
    doc = data.get("document", {})
    title = doc.get("title", "")
    tracking = doc.get("tracking", {})
    cve_id = tracking.get("id", title)

    vulns = data.get("vulnerabilities", [])
    product_tree = data.get("product_tree", {})

    # Build product_id -> identification map
    product_map = {}  # product_id -> {cpe, purl, name}
    _extract_products(product_tree, product_map)

    for vuln in vulns:
        cve = vuln.get("cve", cve_id)
        if not cve or cve == "":
            cve = cve_id

        # CVSS score
        cvss_score = None
        cvss_severity = None
        cvss_vector = None
        for score_entry in vuln.get("scores", []):
            cvss = score_entry.get("cvss_v3") or score_entry.get("cvss_v2")
            if cvss:
                cvss_score = cvss.get("baseScore")
                cvss_severity = cvss.get("baseSeverity", "")
                cvss_vector = cvss.get("vectorString", "")
                break

        # Description from notes
        desc_parts = []
        for note in vuln.get("notes", []):
            if note.get("category") in ("description", "summary"):
                desc_parts.append(note.get("text", ""))
        description = "\n".join(desc_parts)[:2000]

        adv_row = (cve, path, title, cvss_score, cvss_severity, cvss_vector, description)
        rows.append(("advisory", adv_row))

        # Product status mapping
        ps = vuln.get("product_status", {})
        for status_key in ("known_affected", "first_fixed", "fixed", "known_not_affected", "under_investigation"):
            for pid in ps.get(status_key, []):
                info = product_map.get(pid, {})
                if info.get("cpe"):
                    rows.append(("cpe", (cve, info["cpe"], pid, status_key)))
                if info.get("purl"):
                    rows.append(("purl", (cve, info["purl"], info.get("name", ""), pid, status_key, info.get("version_range", ""))))

        # Also index all products in scores (they may not be in product_status)
        for score_entry in vuln.get("scores", []):
            for pid in score_entry.get("products", []):
                info = product_map.get(pid, {})
                if info.get("cpe"):
                    # Check if already indexed via product_status
                    existing = [r for r in rows if r[0] == "cpe" and r[1][0] == cve and r[1][1] == info["cpe"]]
                    if not existing:
                        rows.append(("cpe", (cve, info["cpe"], pid, "unknown")))
                if info.get("purl"):
                    existing = [r for r in rows if r[0] == "purl" and r[1][0] == cve and r[1][1] == info["purl"]]
                    if not existing:
                        rows.append(("purl", (cve, info["purl"], info.get("name", ""), pid, "unknown", info.get("version_range", ""))))

        # References
        for ref in vuln.get("references", []):
            rows.append(("reference", (cve, ref.get("url", ""), ref.get("summary", ""), ref.get("category", ""))))

        # Remediations
        for rem in vuln.get("remediations", []):
            for pid in rem.get("products", []):
                rows.append(("remediation", (cve, pid, rem.get("category", ""), rem.get("details", "")[:1000], rem.get("url", ""))))

    return rows


def _extract_purl_name(purl: str) -> str:
    """Extract package name from PURL: pkg:type/namespace/name@version -> name."""
    if not purl:
        return ""
    m = re.match(r"pkg:([^/]+)/(?:[^@/]+/)?([^@?#]+)", purl)
    if m:
        return m.group(2)
    return ""


def _extract_products(tree: dict, product_map: dict, vendor: str = "", family: str = ""):
    """Recursively extract product identifiers from CSAF product_tree."""
    for branch in tree.get("branches", []):
        cat = branch.get("category", "")
        name = branch.get("name", "")
        if cat == "vendor":
            _extract_products(branch, product_map, vendor=name, family=family)
        elif cat == "product_family":
            _extract_products(branch, product_map, vendor=vendor, family=name)
        elif cat in ("product_name", "product_version_range"):
            _extract_products(branch, product_map, vendor=vendor, family=family)
        else:
            _extract_products(branch, product_map, vendor=vendor, family=family)

    # Leaf product nodes
    product = tree.get("product", {})
    if product:
        pid = product.get("product_id", "")
        if pid:
            helper = product.get("product_identification_helper", {})
            purl = helper.get("purl", "")
            cpe = helper.get("cpe", "")
            # Extract meaningful name: prefer PURL name, then CPE product, then product name
            name = ""
            if purl:
                name = _extract_purl_name(purl)
            if not name and cpe:
                cpe_parts = _normalize_cpe(cpe)
                if len(cpe_parts) >= 2:
                    name = cpe_parts[1]
            if not name:
                name = product.get("name", "")
            product_map[pid] = {
                "cpe": cpe,
                "purl": purl,
                "name": name,
                "version_range": tree.get("name", ""),
            }


# ─── Fetch / Index ──────────────────────────────────────────────────────────

def fetch_index() -> list:
    """Download the CSAF index file and return list of paths."""
    console.print(f"[cyan]Fetching index from {INDEX_URL}...[/cyan]")
    resp = requests.get(INDEX_URL, timeout=60)
    resp.raise_for_status()
    paths = [line.strip() for line in resp.text.strip().split("\n") if line.strip().endswith(".json")]
    console.print(f"[green]Found {len(paths):,} advisory files[/green]")
    return paths


def fetch_csaf_file(session: requests.Session, path: str) -> tuple:
    """Fetch a single CSAF file. Returns (path, data) or (path, None, error) on error."""
    url = f"{BASE_URL}/{path}"
    for attempt in range(3):
        try:
            resp = session.get(url, timeout=30)
            resp.raise_for_status()
            return path, resp.json(), None
        except Exception as e:
            if attempt < 2:
                time.sleep(0.5 * (attempt + 1))
                continue
            return path, None, str(e)[:200]


def bulk_fetch_and_index(conn: sqlite3.Connection, paths: list, skip_existing: bool = True):
    """Download CSAF files sequentially with rate limiting — CPU-friendly."""
    # Filter already indexed
    if skip_existing:
        existing = set()
        for row in conn.execute("SELECT path FROM advisories").fetchall():
            existing.add(row[0])
        paths = [p for p in paths if p not in existing]
        if not paths:
            console.print("[yellow]All advisories already indexed.[/yellow]")
            return

    console.print(f"[cyan]Downloading {len(paths):,} CSAF files (single-threaded, rate-limited)...[/cyan]")

    total_advisories = 0
    total_cpe = 0
    total_purl = 0
    total_refs = 0
    total_rems = 0
    failed = 0
    batch = []
    start = time.time()

    session = requests.Session()
    adapter = requests.adapters.HTTPAdapter(pool_connections=2, pool_maxsize=2)
    session.mount("https://", adapter)
    session.mount("http://", adapter)

    error_samples = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TextColumn("[cyan]{task.fields[rate]:.0f}/s[/cyan]"),
        console=console,
    ) as progress:
        task = progress.add_task("Fetching CSAF", total=len(paths), rate=0)

        for i, path in enumerate(paths):
            # Rate limit: ~30 req/s max to stay CPU-friendly
            time.sleep(0.033)

            url = f"{BASE_URL}/{path}"
            data = None
            error = None
            for attempt in range(3):
                try:
                    resp = session.get(url, timeout=30)
                    resp.raise_for_status()
                    data = resp.json()
                    break
                except Exception as e:
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        error = str(e)[:200]
                        continue
                    error = str(e)[:200]

            if data is None:
                failed += 1
                if error and len(error_samples) < 10:
                    error_samples.append((path, error))
            else:
                try:
                    rows = parse_csaf(data, path)
                    batch.extend(rows)
                except Exception as e:
                    failed += 1
                    err_msg = f"parse error: {str(e)[:100]}"
                    if len(error_samples) < 10:
                        error_samples.append((path, err_msg))

            # Flush batch every 1000 files
            if len(batch) >= 5000 or (i + 1) == len(paths):
                a, c, p, r, rm = _insert_batch(conn, batch)
                total_advisories += a
                total_cpe += c
                total_purl += p
                total_refs += r
                total_rems += rm
                batch = []

            elapsed = time.time() - start
            rate = (i + 1) / elapsed if elapsed > 0 else 0
            progress.update(task, advance=1, rate=rate,
                            description=f"Fetching CSAF [green]+{total_advisories} adv[/green] [red]{failed} err[/red]")

    # Save metadata
    conn.execute("INSERT OR REPLACE INTO metadata VALUES ('indexed_count', ?)", (str(total_advisories),))
    conn.execute("INSERT OR REPLACE INTO metadata VALUES ('last_updated', ?)", (time.strftime("%Y-%m-%dT%H:%M:%SZ"),))
    conn.execute("INSERT OR REPLACE INTO metadata VALUES ('total_files', ?)", (str(len(paths)),))
    conn.commit()

    elapsed = time.time() - start
    summary = (
        f"[green]✓ Indexing complete[/green]\n\n"
        f"  Advisories:  [bold]{total_advisories:,}[/bold]\n"
        f"  CPE entries: [bold]{total_cpe:,}[/bold]\n"
        f"  PURL entries:[bold]{total_purl:,}[/bold]\n"
        f"  References:  [bold]{total_refs:,}[/bold]\n"
        f"  Remediations:[bold]{total_rems:,}[/bold]\n"
        f"  Failed:      [red]{failed:,}[/red]\n"
        f"  Time:        {elapsed:.1f}s"
    )
    if error_samples:
        summary += "\n\n[red]Sample errors:[/red]"
        for path, err in error_samples[:5]:
            summary += f"\n  {path}: {err[:120]}"
    console.print(Panel(summary, title="NCSC-NL CSAF Index",
                        border_style="green" if failed == 0 else "yellow"))


def _cpe_prefix(cpe: str) -> str:
    """Extract CPE prefix (part:vendor:product) for SQL index lookup."""
    parts = _normalize_cpe(cpe)
    if len(parts) >= 3:
        return f"{parts[0]}:{parts[1]}:{parts[2]}"
    return ""


def _insert_batch(conn: sqlite3.Connection, batch: list) -> tuple:
    """Insert a batch of parsed rows into the DB using executemany for speed."""
    adv_count = cpe_count = purl_count = ref_count = rem_count = 0
    # Pre-sort into typed lists
    adv_rows = []
    cpe_rows = []
    purl_rows = []
    ref_rows = []
    rem_rows = []
    for rtype, data in batch:
        if rtype == "advisory":
            adv_rows.append(data)
        elif rtype == "cpe":
            cve, cpe, pid, status = data
            prefix = _cpe_prefix(cpe)
            cpe_rows.append((cve, cpe, prefix, pid, status))
        elif rtype == "purl":
            purl_rows.append(data)
        elif rtype == "reference":
            ref_rows.append(data)
        elif rtype == "remediation":
            rem_rows.append(data)
    try:
        conn.execute("BEGIN")
        if adv_rows:
            conn.executemany(
                "INSERT OR IGNORE INTO advisories (cve, path, title, cvss_score, cvss_severity, cvss_vector, description) VALUES (?,?,?,?,?,?,?)",
                adv_rows,
            )
            adv_count = len(adv_rows)
        if cpe_rows:
            conn.executemany(
                "INSERT OR IGNORE INTO product_cpe (cve, cpe, cpe_prefix, product_id, status) VALUES (?,?,?,?,?)",
                cpe_rows,
            )
            cpe_count = len(cpe_rows)
        if purl_rows:
            conn.executemany(
                "INSERT OR IGNORE INTO product_purl (cve, purl, name, product_id, status, version_range) VALUES (?,?,?,?,?,?)",
                purl_rows,
            )
            purl_count = len(purl_rows)
        if ref_rows:
            conn.executemany(
                "INSERT OR IGNORE INTO references_tbl (cve, url, summary, category) VALUES (?,?,?,?)",
                ref_rows,
            )
            ref_count = len(ref_rows)
        if rem_rows:
            conn.executemany(
                "INSERT OR IGNORE INTO remediations (cve, product_id, category, details, url) VALUES (?,?,?,?,?)",
                rem_rows,
            )
            rem_count = len(rem_rows)
        conn.commit()
    except Exception as e:
        conn.rollback()
        console.print(f"[red]Batch insert error: {e}[/red]")
    return adv_count, cpe_count, purl_count, ref_count, rem_count


# ─── SBOM Parsing ───────────────────────────────────────────────────────────

def parse_sbom(path: str) -> list:
    """Parse SBOM file and return list of components with identifiers."""
    with open(path) as f:
        data = json.load(f)

    components = []

    # Detect format
    if "bomFormat" in data or "specVersion" in data:
        # CycloneDX
        components = _parse_cyclonedx(data)
    elif "SPDXID" in data or "spdxVersion" in data:
        # SPDX
        components = _parse_spdx(data)
    else:
        console.print("[red]Unknown SBOM format. Expected CycloneDX or SPDX.[/red]")
        sys.exit(1)

    return components


def _parse_cyclonedx(data: dict) -> list:
    """Parse CycloneDX SBOM."""
    components = []
    for comp in data.get("components", []):
        entry = {
            "name": comp.get("name", ""),
            "version": comp.get("version", ""),
            "type": comp.get("type", ""),
            "purl": "",
            "cpe_list": [],
        }
        # PURL
        if comp.get("purl"):
            entry["purl"] = comp["purl"]
        # CPE
        for cpe in comp.get("cpe", []):
            entry["cpe_list"].append(cpe)
        # Also check externalReferences for CPE
        for ext_ref in comp.get("externalReferences", []):
            if ext_ref.get("type") == "cpe":
                entry["cpe_list"].append(ext_ref.get("url", ""))

        if entry["purl"] or entry["cpe_list"] or entry["name"]:
            components.append(entry)

    # Also check dependencies (sub-components in CycloneDX 1.5+)
    for dep in data.get("dependencies", []):
        pass  # dependencies just map relationships, not new components

    return components


def _parse_spdx(data: dict) -> list:
    """Parse SPDX SBOM."""
    components = []
    for pkg in data.get("packages", []):
        entry = {
            "name": pkg.get("name", ""),
            "version": pkg.get("versionInfo", ""),
            "type": "",
            "purl": "",
            "cpe_list": [],
        }
        # External refs may contain CPE and PURL
        for ext_ref in pkg.get("externalRefs", []):
            ref_type = ext_ref.get("referenceType", "")
            ref_locator = ext_ref.get("referenceLocator", "")
            if ref_type == "cpe23Type" or ref_type == "cpe":
                entry["cpe_list"].append(ref_locator)
            elif ref_type == "purl":
                entry["purl"] = ref_locator

        if entry["purl"] or entry["cpe_list"] or entry["name"]:
            components.append(entry)

    return components


# ─── Matching ────────────────────────────────────────────────────────────────

def cpe_match(sbom_cpe: str, db_cpe: str) -> bool:
    """Match CPE strings. Supports wildcard matching (version=*)."""
    if not sbom_cpe or not db_cpe:
        return False

    # Normalize: CPE 2.2 (cpe:/) vs CPE 2.3 (cpe:2.3:)
    sbom_parts = _normalize_cpe(sbom_cpe)
    db_parts = _normalize_cpe(db_cpe)

    if not sbom_parts or not db_parts:
        return False

    # Must match: part, vendor, product (indices 0,1,2)
    if len(sbom_parts) < 3 or len(db_parts) < 3:
        return False

    for i in range(min(3, len(sbom_parts), len(db_parts))):
        if sbom_parts[i] != db_parts[i] and sbom_parts[i] != "*" and db_parts[i] != "*":
            return False

    # If db has version info, check version match
    if len(db_parts) > 3 and db_parts[3] != "*" and db_parts[3] != "-":
        if len(sbom_parts) > 3:
            if sbom_parts[3] != db_parts[3] and sbom_parts[3] != "*":
                return False

    return True


def _normalize_cpe(cpe: str) -> list:
    """Normalize CPE to parts list."""
    if cpe.startswith("cpe:2.3:"):
        # CPE 2.3 format
        parts = cpe.split(":")
        return parts[2:]  # skip "cpe" and "2.3"
    elif cpe.startswith("cpe:/"):
        # CPE 2.2 format
        parts = cpe[5:].split(":")
        return parts
    return []


def purl_name_match(sbom_purl: str, db_name: str) -> bool:
    """Match PURL name against a component name."""
    if not sbom_purl or not db_name:
        return False
    # Extract name from PURL
    m = re.match(r"pkg:([^/]+)/(?:[^@/]+/)?([^@?#]+)", sbom_purl)
    if m:
        sbom_name = m.group(2).lower()
        return sbom_name == db_name.lower()
    return False


def purl_exact_match(sbom_purl: str, db_purl: str) -> bool:
    """Exact PURL match (ignoring qualifiers)."""
    if not sbom_purl or not db_purl:
        return False
    # Strip qualifiers for comparison
    sbom_base = sbom_purl.split("?")[0]
    db_base = db_purl.split("?")[0]
    return sbom_base.lower() == db_base.lower()


def _extract_version_from_range(version_range: str) -> str:
    """Extract the version string from a vers: range like 'vers:deb/2.5-1.2' or 'vers:unknown/1.0.0'."""
    if not version_range:
        return ""
    # vers:<ecosystem>/<version>
    if "/" in version_range:
        return version_range.split("/", 1)[1]
    return version_range


def _parse_purl(purl: str):
    """Extract ecosystem and package name from a PURL string."""
    m = re.match(r"pkg:([^/]+)/(?:[^@/]+/)?([^@?#]+)", purl)
    if m:
        return m.group(1), m.group(2).lower()
    return None, None


def _deb_version_compare(a: str, b: str) -> int:
    """Compare two Debian version strings. Returns -1 if a < b, 0 if equal, 1 if a > b.

    Handles epoch:upstream-debian format (e.g., '1:3.3.4-1').
    Strips debian suffixes like '~24.04.1' and '~22.04.1' for upstream comparison.
    """
    def _parse_deb(v):
        epoch = 0
        if ":" in v:
            epoch_s, v = v.split(":", 1)
            epoch = int(epoch_s)
        # Split upstream from debian revision
        if "-" in v:
            upstream, debian_rev = v.rsplit("-", 1)
        else:
            upstream, debian_rev = v, "0"
        return epoch, upstream, debian_rev

    def _split_numeric(s):
        """Split version string into alternating numeric/non-numeric segments."""
        parts = re.findall(r'(\d+|[a-zA-Z]+|[^a-zA-Z\d]+)', s)
        return parts

    def _compare_segments(a_parts, b_parts):
        """Compare two lists of version segments."""
        for i in range(max(len(a_parts), len(b_parts))):
            a_seg = a_parts[i] if i < len(a_parts) else "0"
            b_seg = b_parts[i] if i < len(b_parts) else "0"
            # Numeric comparison
            if a_seg.isdigit() and b_seg.isdigit():
                a_num, b_num = int(a_seg), int(b_seg)
                if a_num < b_num: return -1
                if a_num > b_num: return 1
            else:
                if a_seg < b_seg: return -1
                if a_seg > b_seg: return 1
        return 0

    ea, ua, da = _parse_deb(a)
    eb, ub, db = _parse_deb(b)

    if ea != eb:
        return -1 if ea < eb else 1

    # Strip Ubuntu/Debian suffixes like ~24.04.1 for upstream comparison
    ua_clean = re.sub(r'~\d+\.\d+\.\d+$', '', ua)
    ub_clean = re.sub(r'~\d+\.\d+\.\d+$', '', ub)

    ua_parts = _split_numeric(ua_clean)
    ub_parts = _split_numeric(ub_clean)
    cmp = _compare_segments(ua_parts, ub_parts)
    if cmp != 0:
        return cmp

    # Compare debian revisions
    da_parts = _split_numeric(da)
    db_parts = _split_numeric(db)
    return _compare_segments(da_parts, db_parts)


def _severity_gte(sev: str) -> set:
    """Return set of severities >= given severity."""
    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    min_val = order.get(sev.upper(), 0)
    return {k for k, v in order.items() if v >= min_val}


# ─── Pre-computed Index ──────────────────────────────────────────────────────

def build_index(conn: sqlite3.Connection) -> int:
    """Build vuln_index table from product_purl + advisories.

    Pre-computes all (ecosystem, name, version, cve) combinations so that
    SBOM scanning is a single indexed lookup instead of per-component queries.
    """
    conn.execute("DELETE FROM vuln_index")

    # 1. known_affected entries — exact version match
    conn.execute("""
        INSERT OR IGNORE INTO vuln_index (eco, name, version, cve, severity, score, fix_version)
        SELECT
            CASE
                WHEN p.purl LIKE 'pkg:pypi/%' THEN 'pypi'
                WHEN p.purl LIKE 'pkg:deb/%' THEN 'deb'
                WHEN p.purl LIKE 'pkg:rpm/%' THEN 'rpm'
                WHEN p.purl LIKE 'pkg:maven/%' THEN 'maven'
                WHEN p.purl LIKE 'pkg:nuget/%' THEN 'nuget'
                WHEN p.purl LIKE 'pkg:gem/%' THEN 'gem'
                WHEN p.purl LIKE 'pkg:npm/%' THEN 'npm'
                WHEN p.purl LIKE 'pkg:golang/%' THEN 'golang'
                WHEN p.purl LIKE 'pkg:composer/%' THEN 'composer'
                ELSE 'other'
            END as eco,
            LOWER(p.name),
            REPLACE(p.version_range, SUBSTR(p.version_range, 1, INSTR(p.version_range, '/')), ''),
            p.cve,
            a.cvss_severity,
            a.cvss_score,
            ''
        FROM product_purl p
        JOIN advisories a ON a.cve = p.cve
        WHERE p.status = 'known_affected'
          AND p.version_range LIKE '%/%'
    """)

    # 2. first_fixed entries (deb/rpm) — version below fixed is vulnerable
    conn.execute("""
        INSERT OR IGNORE INTO vuln_index (eco, name, version, cve, severity, score, fix_version)
        SELECT
            CASE
                WHEN p.purl LIKE 'pkg:deb/%' THEN 'deb'
                WHEN p.purl LIKE 'pkg:rpm/%' THEN 'rpm'
                ELSE 'other'
            END as eco,
            LOWER(p.name),
            REPLACE(p.version_range, SUBSTR(p.version_range, 1, INSTR(p.version_range, '/')), ''),
            p.cve,
            a.cvss_severity,
            a.cvss_score,
            REPLACE(p.version_range, SUBSTR(p.version_range, 1, INSTR(p.version_range, '/')), '')
        FROM product_purl p
        JOIN advisories a ON a.cve = p.cve
        WHERE p.status = 'first_fixed'
          AND p.version_range LIKE '%/%'
    """)

    conn.commit()
    count = conn.execute("SELECT COUNT(*) FROM vuln_index").fetchone()[0]
    return count


def _scan_cve_by_advisory_name(conn: sqlite3.Connection, pkg_name: str, eco: str) -> list:
    """Cross-reference: find CVEs where advisory description mentions the package name.

    Catches CVEs that exist in the DB but are mapped to different ecosystems
    (e.g., an npm CVE mapped only to OCI containers, not the npm package name).
    """
    rows = conn.execute("""
        SELECT DISTINCT a.cve, a.cvss_severity, a.cvss_score, a.description, a.title
        FROM advisories a
        WHERE (a.description LIKE '%' || ? || '%' OR a.title LIKE '%' || ? || '%')
          AND a.cve NOT IN (
              SELECT cve FROM product_purl WHERE LOWER(name) = ?
          )
        LIMIT 50
    """, (pkg_name, pkg_name, pkg_name)).fetchall()

    results = []
    for cve, severity, score, desc, title in rows:
        # Additional filter: check if the package name appears in a meaningful context
        # (not just as a substring of another word)
        text = f"{title or ''} {desc or ''}".lower()
        # Word boundary check
        if re.search(r'(?:^|[\s\-_/])' + re.escape(pkg_name) + r'(?:$|[\s\-_/,.\]])', text):
            results.append({
                "cve": cve,
                "severity": severity or "UNKNOWN",
                "score": score,
                "fix": "",
                "cross_ref": True,
            })
    return results


def scan_sbom(conn: sqlite3.Connection, components: list, severity_filter: str = None) -> list:
    """Match SBOM components against vulnerability DB.

    Strategy:
    1. Try fast path: vuln_index lookup (eco, name) → check version
    2. Fallback: per-component query for first_fixed comparison
    3. Cross-reference: CVEs in advisories that mention the package name
       but aren't mapped to the SBOM's ecosystem
    """
    # Check if vuln_index is populated
    index_count = conn.execute("SELECT COUNT(*) FROM vuln_index").fetchone()[0]
    use_index = index_count > 0

    findings = []
    seen = set()

    if use_index:
        # === FAST PATH: bulk lookup from pre-computed index ===
        # Build a lookup dict: (eco, name) → [(version, cve, severity, score, fix_version)]
        index_rows = conn.execute("SELECT eco, name, version, cve, severity, score, fix_version FROM vuln_index").fetchall()

        # Group by (eco, name) for fast lookup
        from collections import defaultdict
        index_by_name = defaultdict(list)
        for eco, name, ver, cve, sev, score, fix in index_rows:
            index_by_name[(eco, name)].append((ver, cve, sev, score, fix))

        for comp in components:
            eco, pkg_name = _parse_purl(comp.get("purl", ""))
            cv = comp["version"]
            if not pkg_name:
                continue

            cves_found = {}

            # 1. Direct index lookup
            for ver, cve, sev, score, fix in index_by_name.get((eco, pkg_name), []):
                if ver == cv:
                    cves_found[cve] = fix
                elif eco in ("deb", "rpm") and fix:
                    # first_fixed: vulnerable if installed < fixed
                    try:
                        if _deb_version_compare(cv, fix) < 0:
                            cves_found[cve] = fix
                    except Exception:
                        pass

            # 2. Cross-reference for npm/golang/gem (ecosystems with sparse NCSC-NL coverage)
            if eco in ("npm", "golang", "gem") and not cves_found:
                for item in _scan_cve_by_advisory_name(conn, pkg_name, eco):
                    cves_found[item["cve"]] = item["fix"]

            # 3. CPE matching
            if comp.get("cpe_list"):
                for sbom_cpe in comp["cpe_list"]:
                    prefix = _cpe_prefix(sbom_cpe)
                    if not prefix:
                        continue
                    rows = conn.execute(
                        "SELECT cve, cpe FROM product_cpe WHERE status IN ('known_affected', 'unknown') AND cpe_prefix=?",
                        (prefix,),
                    ).fetchall()
                    for cve, db_cpe in rows:
                        if cpe_match(sbom_cpe, db_cpe):
                            cves_found.setdefault(cve, "")

            # Build findings
            for cve, fix_ver in cves_found.items():
                key = (cve, comp["name"], cv)
                if key in seen:
                    continue
                seen.add(key)

                adv = conn.execute(
                    "SELECT cvss_score, cvss_severity, cvss_vector, description FROM advisories WHERE cve=?",
                    (cve,),
                ).fetchone()
                if not adv:
                    continue

                score, severity, vector, desc = adv
                if severity_filter and severity:
                    if severity.upper() not in _severity_gte(severity_filter):
                        continue

                # Get remediation info
                fixes = conn.execute(
                    "SELECT r.category, r.details, r.url FROM remediations r WHERE r.cve=? AND r.category IN ('vendor_fix', 'workaround')",
                    (cve,),
                ).fetchall()
                fix_info = "; ".join(f[1][:100] for f in fixes if f[1]) if fixes else ""
                if not fix_info and fix_ver:
                    fix_info = f"Fixed in {fix_ver}"

                refs = conn.execute(
                    "SELECT url, summary FROM references_tbl WHERE cve=? LIMIT 3",
                    (cve,),
                ).fetchall()

                findings.append({
                    "cve": cve,
                    "component": comp["name"],
                    "version": cv,
                    "purl": comp.get("purl", ""),
                    "cpe": comp.get("cpe_list", [""])[0] if comp.get("cpe_list") else "",
                    "severity": severity or "UNKNOWN",
                    "score": score,
                    "vector": vector or "",
                    "description": desc or "",
                    "fix": fix_info,
                    "references": [(r[0], r[1]) for r in refs],
                })

    else:
        # === FALLBACK PATH: per-component queries (no pre-computed index) ===
        for comp in components:
            cves_found = {}  # cve -> fix_version string (if available)

            # --- CPE matching ---
            if comp.get("cpe_list"):
                for sbom_cpe in comp["cpe_list"]:
                    prefix = _cpe_prefix(sbom_cpe)
                    if not prefix:
                        continue
                    rows = conn.execute(
                        "SELECT cve, cpe FROM product_cpe WHERE status IN ('known_affected', 'unknown') AND cpe_prefix=?",
                        (prefix,),
                    ).fetchall()
                    for cve, db_cpe in rows:
                        if cpe_match(sbom_cpe, db_cpe):
                            cves_found.setdefault(cve, "")

            # --- PURL matching (version-aware) ---
            if comp.get("purl"):
                eco, pkg_name = _parse_purl(comp["purl"])
                comp_version = comp["version"]

                # 1. Exact PURL match (name + version baked into PURL)
                purl_base = comp["purl"].split("?")[0].lower()
                rows = conn.execute(
                    "SELECT cve, status FROM product_purl WHERE status IN ('known_affected', 'unknown') AND LOWER(purl)=?",
                    (purl_base,),
                ).fetchall()
                for cve, status in rows:
                    cves_found.setdefault(cve, "")

                # 2. Version-aware matching by ecosystem
                if pkg_name:
                    if eco == "pypi":
                        rows = conn.execute(
                            "SELECT cve, version_range FROM product_purl WHERE LOWER(name)=? AND status='known_affected'",
                            (pkg_name,),
                        ).fetchall()
                        for cve, vr in rows:
                            affected_ver = _extract_version_from_range(vr)
                            if affected_ver and affected_ver == comp_version:
                                cves_found[cve] = ""

                    elif eco in ("deb", "rpm"):
                        rows = conn.execute(
                            "SELECT cve, version_range FROM product_purl WHERE LOWER(name)=? AND status='first_fixed'",
                            (pkg_name,),
                        ).fetchall()
                        for cve, vr in rows:
                            fixed_ver = _extract_version_from_range(vr)
                            if not fixed_ver:
                                continue
                            try:
                                if _deb_version_compare(comp_version, fixed_ver) < 0:
                                    cves_found[cve] = fixed_ver
                            except Exception:
                                cves_found.setdefault(cve, fixed_ver)

                        rows = conn.execute(
                            "SELECT cve, version_range FROM product_purl WHERE LOWER(name)=? AND status='known_affected'",
                            (pkg_name,),
                        ).fetchall()
                        for cve, vr in rows:
                            affected_ver = _extract_version_from_range(vr)
                            if affected_ver and affected_ver == comp_version:
                                cves_found[cve] = ""

                    elif eco in ("maven", "nuget", "gem", "npm", "golang", "composer"):
                        rows = conn.execute(
                            "SELECT cve, version_range FROM product_purl WHERE LOWER(name)=? AND status='known_affected'",
                            (pkg_name,),
                        ).fetchall()
                        for cve, vr in rows:
                            affected_ver = _extract_version_from_range(vr)
                            if affected_ver and affected_ver == comp_version:
                                cves_found[cve] = ""

                    else:
                        rows = conn.execute(
                            "SELECT cve, status FROM product_purl WHERE status IN ('known_affected', 'unknown') AND LOWER(name)=?",
                            (pkg_name,),
                        ).fetchall()
                        for cve, status in rows:
                            cves_found.setdefault(cve, "")

            # --- Build findings ---
            for cve, fix_ver in cves_found.items():
                key = (cve, comp["name"], comp["version"])
                if key in seen:
                    continue
                seen.add(key)

                adv = conn.execute(
                    "SELECT cvss_score, cvss_severity, cvss_vector, description FROM advisories WHERE cve=?",
                    (cve,),
                ).fetchone()

                if not adv:
                    continue

                score, severity, vector, desc = adv

                if severity_filter and severity:
                    if severity.upper() not in _severity_gte(severity_filter):
                        continue

                fixes = conn.execute(
                    "SELECT r.category, r.details, r.url FROM remediations r WHERE r.cve=? AND r.category IN ('vendor_fix', 'workaround')",
                    (cve,),
                ).fetchall()
                fix_info = "; ".join(f[1][:100] for f in fixes if f[1]) if fixes else ""
                if not fix_info and fix_ver:
                    fix_info = f"Fixed in {fix_ver}"

                refs = conn.execute(
                    "SELECT url, summary FROM references_tbl WHERE cve=? LIMIT 3",
                    (cve,),
                ).fetchall()

                findings.append({
                    "cve": cve,
                    "component": comp["name"],
                    "version": comp["version"],
                    "purl": comp.get("purl", ""),
                    "cpe": comp.get("cpe_list", [""])[0] if comp.get("cpe_list") else "",
                    "severity": severity or "UNKNOWN",
                    "score": score,
                    "vector": vector or "",
                    "description": desc or "",
                    "fix": fix_info,
                    "references": [(r[0], r[1]) for r in refs],
                })

    # Sort by score descending
    findings.sort(key=lambda f: f.get("score") or 0, reverse=True)
    return findings



# ─── CLI Commands ────────────────────────────────────────────────────────────

@click.group()
@click.option("--db-dir", default=None, help="Database directory (default: ~/.ncscvuln)")
@click.pass_context
def cli(ctx, db_dir):
    """ncscvuln - Offline vulnerability scanner using NCSC-NL CSAF data."""
    ctx.ensure_object(dict)
    ctx.obj["db_dir"] = Path(db_dir) if db_dir else DEFAULT_DB_DIR


@cli.command()
@click.option("--workers", default=MAX_WORKERS, help="Parallel download workers")
@click.option("--no-skip", is_flag=True, help="Re-download already indexed files")
@click.pass_context
def fetch(ctx, workers, no_skip):
    """Download and index all NCSC-NL CSAF advisories."""
    global MAX_WORKERS
    MAX_WORKERS = workers
    db_dir = ctx.obj["db_dir"]
    db_path = get_db_path(db_dir)
    conn = init_db(db_path)
    paths = fetch_index()
    bulk_fetch_and_index(conn, paths, skip_existing=not no_skip)
    conn.close()


@cli.command()
@click.argument("sbom_file", type=click.Path(exists=True))
@click.option("--severity", "-s", default=None, type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"]), help="Minimum severity filter")
@click.option("--format", "output_format", default="table", type=click.Choice(["table", "json", "csv"]), help="Output format")
@click.option("--fail-on", default=None, type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"]), help="Exit non-zero if findings at this severity or above")
@click.pass_context
def scan(ctx, sbom_file, severity, output_format, fail_on):
    """Scan an SBOM file for known vulnerabilities."""
    db_dir = ctx.obj["db_dir"]
    db_path = get_db_path(db_dir)
    if not db_path.exists():
        console.print("[red]No vulnerability database found. Run 'ncscvuln fetch' first.[/red]")
        sys.exit(1)

    conn = init_db(db_path)
    indexed = get_indexed_count(conn)
    if indexed == 0:
        console.print("[red]Database is empty. Run 'ncscvuln fetch' first.[/red]")
        sys.exit(1)

    console.print(f"[cyan]Database: {indexed:,} advisories indexed[/cyan]")
    console.print(f"[cyan]Scanning: {sbom_file}[/cyan]")

    # Auto-build vuln_index if empty
    idx_count = conn.execute("SELECT COUNT(*) FROM vuln_index").fetchone()[0]
    if idx_count == 0:
        console.print("[yellow]Building vulnerability index (one-time)...[/yellow]")
        idx_count = build_index(conn)
        console.print(f"[green]Index built: {idx_count:,} entries[/green]")

    components = parse_sbom(sbom_file)
    console.print(f"[cyan]Components: {len(components)}[/cyan]")

    findings = scan_sbom(conn, components, severity_filter=severity)

    if output_format == "json":
        _print_json(findings)
    elif output_format == "csv":
        _print_csv(findings)
    else:
        _print_table(findings)

    conn.close()

    # Summary
    if findings:
        console.print(f"\n[red]✗ {len(findings)} vulnerabilities found[/red]")
        if fail_on:
            fail_sevs = _severity_gte(fail_on)
            if any(f["severity"] in fail_sevs for f in findings):
                sys.exit(1)
    else:
        console.print(f"\n[green]✓ No vulnerabilities found[/green]")


@cli.command()
@click.pass_context
def reindex(ctx):
    """Rebuild the pre-computed vulnerability index for fast scanning."""
    db_dir = ctx.obj["db_dir"]
    db_path = get_db_path(db_dir)
    if not db_path.exists():
        console.print("[red]No database found.[/red]")
        sys.exit(1)

    conn = init_db(db_path)
    indexed = get_indexed_count(conn)
    if indexed == 0:
        console.print("[red]Database is empty. Run 'ncscvuln fetch' first.[/red]")
        sys.exit(1)

    console.print("[cyan]Building vulnerability index...[/cyan]")
    count = build_index(conn)
    console.print(f"[green]✓ Index built: {count:,} entries[/green]")
    conn.close()


@cli.command()
@click.pass_context
def stats(ctx):
    """Show database statistics."""
    db_dir = ctx.obj["db_dir"]
    db_path = get_db_path(db_dir)
    if not db_path.exists():
        console.print("[red]No database found.[/red]")
        sys.exit(1)

    conn = init_db(db_path)
    adv_count = conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
    cpe_count = conn.execute("SELECT COUNT(*) FROM product_cpe").fetchone()[0]
    purl_count = conn.execute("SELECT COUNT(*) FROM product_purl").fetchone()[0]
    ref_count = conn.execute("SELECT COUNT(*) FROM references_tbl").fetchone()[0]
    rem_count = conn.execute("SELECT COUNT(*) FROM remediations").fetchone()[0]

    # Severity distribution
    sev_rows = conn.execute(
        "SELECT cvss_severity, COUNT(*) FROM advisories WHERE cvss_severity != '' GROUP BY cvss_severity ORDER BY COUNT(*) DESC"
    ).fetchall()

    last_updated = conn.execute("SELECT value FROM metadata WHERE key='last_updated'").fetchone()
    db_size = db_path.stat().st_size

    table = Table(title="NCSC-NL Vulnerability Database", border_style="cyan")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    table.add_row("Advisories", f"{adv_count:,}")
    table.add_row("CPE entries", f"{cpe_count:,}")
    table.add_row("PURL entries", f"{purl_count:,}")
    table.add_row("References", f"{ref_count:,}")
    table.add_row("Remediations", f"{rem_count:,}")
    table.add_row("DB size", f"{db_size / 1024 / 1024:.1f} MB")
    table.add_row("Last updated", last_updated[0] if last_updated else "N/A")
    console.print(table)

    if sev_rows:
        sev_table = Table(title="Severity Distribution", border_style="yellow")
        sev_table.add_column("Severity")
        sev_table.add_column("Count", justify="right")
        sev_colors = {"CRITICAL": "red bold", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green", "UNKNOWN": "dim"}
        for sev, count in sev_rows:
            sev_table.add_row(f"[{sev_colors.get(sev, 'white')}]{sev}[/]", f"{count:,}")
        console.print(sev_table)

    conn.close()


@cli.command()
@click.pass_context
def update(ctx):
    """Incrementally update the database (fetch new/changed files only)."""
    ctx.invoke(fetch, workers=MAX_WORKERS, no_skip=False)


# ─── Output Formatters ──────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": "red bold",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "dim",
}


def _print_table(findings: list):
    """Print findings as a rich table."""
    if not findings:
        return

    table = Table(title="Vulnerability Findings", border_style="red", show_lines=True)
    table.add_column("CVE", style="bold cyan", no_wrap=True)
    table.add_column("Severity")
    table.add_column("Score", justify="right")
    table.add_column("Component")
    table.add_column("Version")
    table.add_column("Fix")

    for f in findings:
        sev_color = SEVERITY_COLORS.get(f["severity"], "white")
        score_str = f"{f['score']:.1f}" if f["score"] else "-"
        table.add_row(
            f["cve"],
            f"[{sev_color}]{f['severity']}[/]",
            score_str,
            f["component"],
            f["version"],
            (f["fix"][:60] + "...") if len(f["fix"]) > 60 else f["fix"],
        )

    console.print(table)

    # Detail section for top findings
    critical_high = [f for f in findings if f["severity"] in ("CRITICAL", "HIGH")]
    if critical_high:
        console.print("\n[bold red]── Critical/High Details ──[/bold red]")
        for f in critical_high[:10]:
            console.print(f"\n[bold cyan]{f['cve']}[/bold cyan] - {f['component']} {f['version']}")
            if f["description"]:
                desc = f["description"][:200].replace("\n", " ")
                console.print(f"  {desc}...")
            if f["references"]:
                for url, summary in f["references"][:2]:
                    console.print(f"  [link={url}]{url}[/link]")


def _print_json(findings: list):
    """Print findings as JSON."""
    click.echo(json.dumps(findings, indent=2))


def _print_csv(findings: list):
    """Print findings as CSV."""
    import csv
    writer = csv.writer(sys.stdout)
    writer.writerow(["CVE", "Severity", "Score", "Component", "Version", "PURL", "CPE", "Fix", "Description"])
    for f in findings:
        writer.writerow([
            f["cve"], f["severity"], f["score"] or "",
            f["component"], f["version"], f["purl"], f["cpe"],
            f["fix"], f["description"][:200],
        ])


if __name__ == "__main__":
    cli()
