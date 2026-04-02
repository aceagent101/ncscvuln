# ncscvuln

Offline vulnerability scanner using [NCSC-NL CSAF](https://vulnerabilities.ncsc.nl/) data — like [trivy](https://trivy.dev/) but backed by the Dutch National Cyber Security Centre's CSAF feed.

## Why?

- **341,000+** CSAF advisories from NCSC-NL (a CSAF Trusted Provider)
- **Offline** — download once, scan anywhere, no network needed
- **CPE + PURL matching** — works with CycloneDX and SPDX SBOMs
- **Fast** — SQLite-backed with indexed lookups, ~290 files/s download
- **Free** — open source, no API keys needed

## Install

```bash
pip install .
# or directly:
pip install click requests rich packageurl-python
python ncscvuln.py --help
```

## Usage

### 1. Fetch & index all advisories

```bash
ncscvuln fetch
```

Downloads ~341K CSAF JSON files from `https://vulnerabilities.ncsc.nl/csaf/v2/` and indexes them into `~/.ncscvuln/vulns.db`. First run takes ~20 minutes (1.5 GB of JSON). Incremental updates (`ncscvuln update`) are fast — only new/changed files are fetched.

Options:
- `--workers N` — parallel download workers (default: 4)
- `--no-skip` — re-download already indexed files
- `--db-dir PATH` — custom database directory

### 2. Scan an SBOM

```bash
ncscvuln scan sbom.json
ncscvuln scan sbom.json --severity HIGH --format json
ncscvuln scan sbom.json --fail-on HIGH  # exit 1 if HIGH/CRITICAL found
```

Supported SBOM formats:
- **CycloneDX** (JSON, any spec version)
- **SPDX** (JSON, any version)

Matching strategy:
- **CPE prefix matching** — extracts `part:vendor:product` from SBOM CPEs and matches against the CSAF `known_affected` product CPEs
- **PURL matching** — exact PURL match and package-name-based matching
- Components with `known_affected` or `unknown` status are reported

Options:
- `--severity` / `-s` — minimum severity: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- `--format` / `-f` — output format: `table` (default), `json`, `csv`
- `--fail-on` — exit code 1 if findings at this severity or above (for CI/CD)

### 3. Database stats

```bash
ncscvuln stats
```

### 4. Incremental update

```bash
ncscvuln update
```

Uses the `changes.csv` feed to only fetch modified advisories.

## Output

### Table (default)
```
                     Vulnerability Findings
┏━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━┳━━━━━┓
┃ CVE           ┃ Severity ┃ Score ┃ Component ┃ Version ┃ Fix ┃
┡━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━╇━━━━━┩
│ CVE-2024-5535 │ CRITICAL │   9.1 │ openssl   │ 3.0.2   │     │
│ CVE-2024-6197 │ HIGH     │   8.8 │ curl      │ 7.81.0  │     │
└───────────────┴──────────┴───────┴───────────┴─────────┴─────┘
```

### JSON
```bash
ncscvuln scan sbom.json -f json | jq '.[] | select(.severity == "CRITICAL")'
```

### CSV
```bash
ncscvuln scan sbom.json -f csv > findings.csv
```

## Data Source

- **Source**: https://vulnerabilities.ncsc.nl/
- **Format**: CSAF 2.0 JSON
- **Provider**: National Cyber Security Centre (Netherlands)
- **Feed URL**: https://vulnerabilities.ncsc.nl/csaf/v2/
- **Index**: https://vulnerabilities.ncsc.nl/csaf/v2/index.txt
- **Count**: ~341,700 advisories (as of March 2026)

## Database Schema

The local SQLite database (`~/.ncscvuln/vulns.db`) contains:

| Table | Content |
|-------|---------|
| `advisories` | CVE, title, CVSS score/severity/vector, description |
| `product_cpe` | CVE → CPE mappings with status (known_affected, first_fixed, etc.) |
| `product_purl` | CVE → PURL mappings with name, status, version range |
| `references_tbl` | Advisory reference URLs |
| `remediations` | Fix/workaround details |

## Limitations

- **Version range matching**: The tool does exact CPE/PURL name matching. It doesn't perform semver or version-range comparison. For `first_fixed` entries, version comparison would be needed to determine if a specific SBOM version is actually affected.
- **Coverage**: NCSC-NL aggregates from multiple sources (NVD, vendor advisories, etc.) but may not have all CVEs. For comprehensive coverage, combine with trivy's NVD/GitHub Advisory DB.
- **CPE vs PURL**: Some CSAF entries only have CPEs, some only PURLs. Components without either identifier in the SBOM won't match.

## License

MIT
