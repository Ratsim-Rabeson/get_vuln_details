# get_vuln

A command-line tool that fetches comprehensive vulnerability information from multiple security databases and compiles it into a single, detailed view. Outputs to the terminal with color-coded severity, and optionally generates reports in Markdown, JSON, CSV, or PDF.

---

## Table of Contents

- [Features](#features)
- [Data Sources](#data-sources)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Basic Lookup](#basic-lookup)
  - [Generate a Report](#generate-a-report)
  - [Use an NVD API Key](#use-an-nvd-api-key)
- [Output Formats](#output-formats)
- [What You Get](#what-you-get)
- [Examples](#examples)
- [CLI Reference](#cli-reference)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## Features

- **Single-command CVE lookup** — one `--id` flag gets you everything
- **Multi-source aggregation** — pulls from NVD, EPSS, and CISA KEV in one shot
- **Color-coded terminal output** — severity levels are highlighted for quick triage
- **Flexible report export** — Markdown, JSON, CSV, or PDF with the `--report -o` flag
- **Zero dependencies for core use** — runs on Python standard library alone (PDF export auto-installs `fpdf2` if needed)
- **NVD API key support** — optional key to bypass rate limits for bulk lookups

---

## Data Sources

| Source | What It Provides |
|--------|-----------------|
| **[NVD](https://nvd.nist.gov/)** (NIST National Vulnerability Database) | Full CVE details: description, CVSS v2/v3.1/v4.0 scores and vectors, CWE weaknesses, affected products (CPE), references, publication dates |
| **[EPSS](https://www.first.org/epss/)** (Exploit Prediction Scoring System) | Probability that the vulnerability will be exploited in the wild within the next 30 days, plus its percentile ranking |
| **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** (Known Exploited Vulnerabilities) | Whether the CVE is actively exploited, vendor/product info, remediation deadlines, and ransomware campaign association |

---

## Requirements

- **Python 3.6+** (uses only the standard library)
- **Internet access** (to reach the NVD, EPSS, and CISA APIs)
- **`fpdf2`** — only required if you export to PDF (auto-installed on first use)

---

## Installation

No installation needed. Clone or download the script and run it directly:

```bash
git clone <repo-url> && cd GET_VUL_INFO

# Or just download the single file
curl -O get_vuln.py
```

Make it executable (optional):

```bash
chmod +x get_vuln.py
```

---

## Usage

### Basic Lookup

Query a CVE and print results to the terminal:

```bash
python3 get_vuln.py --id CVE-2024-3094
```

Output includes color-coded severity, full CVSS breakdown, EPSS score, CISA KEV status, affected products, and all references.

### Generate a Report

Add `--report -o <filename>` to save a report. The format is determined by the file extension:

```bash
# Markdown report
python3 get_vuln.py --id CVE-2024-3094 --report -o report.md

# JSON (structured, machine-readable)
python3 get_vuln.py --id CVE-2024-3094 --report -o report.json

# CSV (flat, spreadsheet-friendly)
python3 get_vuln.py --id CVE-2024-3094 --report -o report.csv

# PDF (formatted document)
python3 get_vuln.py --id CVE-2024-3094 --report -o report.pdf
```

> The console output is always displayed regardless of whether a report is generated.

### Use an NVD API Key

The NVD public API is rate-limited to ~5 requests per 30 seconds. If you plan to run many lookups, [request a free API key](https://nvd.nist.gov/developers/request-an-api-key) and pass it with `--api-key`:

```bash
python3 get_vuln.py --id CVE-2024-3094 --api-key YOUR_NVD_API_KEY
```

This increases your rate limit to ~50 requests per 30 seconds.

---

## Output Formats

### Terminal (default, always shown)

```
────────────────────────────────────────────────────────────
  CVE-2024-3094
────────────────────────────────────────────────────────────
  Score: 10.0  |  Severity: CRITICAL  |  CVSS 3.1
  Status: Modified
  Published: 2024-03-29T17:15:21.150
  ...
```

Severity is color-coded:
- **CRITICAL** — red
- **HIGH** — yellow
- **MEDIUM** — orange
- **LOW** — green

### Markdown (`.md`)

Structured report with tables for summary, CVSS metrics, affected products, and a reference list. Renders cleanly on GitHub, GitLab, or any Markdown viewer.

### JSON (`.json`)

Complete structured data with all fields. Ideal for:
- Piping into other tools (`jq`, custom scripts)
- Storing in databases
- Feeding into dashboards or ticketing systems

### CSV (`.csv`)

Single-row flattened format with columns for all key fields. Multi-value fields (products, references) are semicolon-separated. Easy to open in Excel, Google Sheets, or import into databases.

### PDF (`.pdf`)

Formatted document with sections, headings, and key-value layout. Suitable for sharing with non-technical stakeholders or attaching to reports.

> **Note:** PDF export requires `fpdf2`. On first use, it will be installed automatically via pip.

---

## What You Get

Every lookup returns the following information (when available):

| Data Point | Description |
|-----------|-------------|
| **CVE ID** | The vulnerability identifier |
| **Description** | Full English description of the vulnerability |
| **Published / Modified** | When the CVE was published and last updated |
| **Vulnerability Status** | NVD analysis status (Analyzed, Modified, etc.) |
| **CVSS v4.0 / v3.1 / v2.0** | All available scores, vectors, and individual metrics (attack vector, complexity, privileges, scope, CIA impact, exploitability/impact sub-scores) |
| **Primary Score & Severity** | The highest-version CVSS score available, used as the headline |
| **CWE Weaknesses** | Weakness types (e.g., CWE-79 for XSS, CWE-506 for embedded malicious code) |
| **EPSS Score** | Exploit probability (0-100%) and percentile ranking |
| **CISA KEV Status** | Whether it's actively exploited, with vendor, product, remediation deadline, and ransomware association |
| **Affected Products** | CPE strings with version ranges showing exactly which software versions are vulnerable |
| **References** | All reference URLs with tags (Vendor Advisory, Exploit, Patch, Third Party Advisory, etc.) |

---

## Examples

### Quick triage of a critical supply-chain vulnerability

```bash
python3 get_vuln.py --id CVE-2024-3094
```

### Generate a Markdown report for your security team

```bash
python3 get_vuln.py --id CVE-2021-44228 --report -o log4shell.md
```

### Export JSON for automated processing

```bash
python3 get_vuln.py --id CVE-2023-44487 --report -o http2-rapid-reset.json
```

### Bulk lookup with an API key (scripted)

```bash
for cve in CVE-2024-3094 CVE-2021-44228 CVE-2023-44487; do
  python3 get_vuln.py --id "$cve" --report -o "${cve}.json" --api-key "$NVD_API_KEY"
  sleep 1
done
```

### Pipe JSON output into jq

```bash
python3 get_vuln.py --id CVE-2024-3094 --report -o /dev/stdout 2>/dev/null | jq '.primary_severity'
```

> **Tip:** Use `-o /dev/stdout` to send the report to stdout (redirect stderr with `2>/dev/null` to suppress progress messages).

---

## CLI Reference

```
usage: get_vuln --id CVE-ID [--report -o FILE] [--api-key KEY]

Fetch comprehensive vulnerability information from NVD, EPSS, and CISA KEV.

required arguments:
  --id ID              Vulnerability ID (e.g. CVE-2024-3094)

optional arguments:
  --report             Generate a report file (requires -o)
  -o FILE, --output FILE
                       Output file path — format is inferred from extension:
                         .md   Markdown
                         .json JSON
                         .csv  CSV
                         .pdf  PDF
  --api-key KEY        NVD API key (optional, increases rate limit)
  -h, --help           Show help message and exit
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `Request failed for ...` | Check your internet connection. NVD/CISA APIs may be temporarily unavailable. Retry after a moment. |
| `CVE not found in NVD` | The CVE ID may not exist yet or may be reserved. Verify the ID on [nvd.nist.gov](https://nvd.nist.gov/). |
| Rate-limited by NVD | Get a free API key at [NVD API Key Request](https://nvd.nist.gov/developers/request-an-api-key) and pass it with `--api-key`. |
| PDF export fails | Ensure pip is available. The script auto-installs `fpdf2`, but this requires write access to your Python packages. Use a virtualenv if needed. |
| `Unsupported output format` | Only `.md`, `.json`, `.csv`, and `.pdf` are supported. Check your `-o` filename extension. |

---

## License

MIT
