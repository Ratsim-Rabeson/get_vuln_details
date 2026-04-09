#!/usr/bin/env python3
"""
get_vuln - Fetch comprehensive vulnerability information from multiple sources.

Sources:
  - NVD (NIST National Vulnerability Database) API v2.0
  - CISA Known Exploited Vulnerabilities (KEV) catalog
  - FIRST EPSS (Exploit Prediction Scoring System)

Usage:
  python3 get_vuln.py --id CVE-2024-3094
  python3 get_vuln.py --id CVE-2024-3094 --report -o report.json
  python3 get_vuln.py --id CVE-2024-3094 --report -o report.md
  python3 get_vuln.py --id CVE-2024-3094 --report -o report.csv
  python3 get_vuln.py --id CVE-2024-3094 --report -o report.pdf
  python3 get_vuln.py --id CVE-2024-3094 --api-key YOUR_NVD_API_KEY
"""

import argparse
import csv
import io
import json
import os
import re
import ssl
import sys
import textwrap
import urllib.error
import urllib.request
from datetime import datetime


# ---------------------------------------------------------------------------
# HTTP helpers (stdlib only – no 'requests' dependency)
# ---------------------------------------------------------------------------

def _build_opener(api_key=None):
    """Build a urllib opener, optionally with NVD API key header."""
    ctx = ssl.create_default_context()
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    opener = urllib.request.build_opener(*handlers)
    opener.addheaders = [("User-Agent", "get_vuln/1.0")]
    if api_key:
        opener.addheaders.append(("apiKey", api_key))
    return opener


def http_get_json(url, api_key=None, timeout=30):
    """GET *url* and return parsed JSON, or None on failure."""
    opener = _build_opener(api_key)
    try:
        req = urllib.request.Request(url)
        for hdr, val in opener.addheaders:
            req.add_header(hdr, val)
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return json.loads(raw)
    except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, OSError) as exc:
        print(f"  [!] Request failed for {url}: {exc}", file=sys.stderr)
        return None


# ---------------------------------------------------------------------------
# Data fetchers
# ---------------------------------------------------------------------------

def fetch_nvd(cve_id, api_key=None):
    """Fetch CVE details from NVD API v2.0."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    print(f"[*] Querying NVD for {cve_id} ...")
    data = http_get_json(url, api_key=api_key, timeout=30)
    if not data:
        return None
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None
    return vulns[0].get("cve", {})


def fetch_epss(cve_id):
    """Fetch EPSS score from FIRST.org."""
    url = f"https://api.first.org/data/v1/epss?cve={cve_id}"
    print(f"[*] Querying EPSS for {cve_id} ...")
    data = http_get_json(url, timeout=15)
    if not data:
        return None
    entries = data.get("data", [])
    return entries[0] if entries else None


def fetch_cisa_kev(cve_id):
    """Check CISA Known Exploited Vulnerabilities catalog."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    print(f"[*] Checking CISA KEV catalog ...")
    data = http_get_json(url, timeout=30)
    if not data:
        return None
    for vuln in data.get("vulnerabilities", []):
        if vuln.get("cveID") == cve_id:
            return vuln
    return None


# ---------------------------------------------------------------------------
# Parsing / normalisation
# ---------------------------------------------------------------------------

def parse_cvss_v31(metrics):
    """Extract CVSS v3.1 info from NVD metrics block."""
    for entry in metrics.get("cvssMetricV31", []):
        d = entry.get("cvssData", {})
        return {
            "version": d.get("version", "3.1"),
            "vector": d.get("vectorString", "N/A"),
            "base_score": d.get("baseScore", "N/A"),
            "base_severity": d.get("baseSeverity", "N/A"),
            "attack_vector": d.get("attackVector", "N/A"),
            "attack_complexity": d.get("attackComplexity", "N/A"),
            "privileges_required": d.get("privilegesRequired", "N/A"),
            "user_interaction": d.get("userInteraction", "N/A"),
            "scope": d.get("scope", "N/A"),
            "confidentiality_impact": d.get("confidentialityImpact", "N/A"),
            "integrity_impact": d.get("integrityImpact", "N/A"),
            "availability_impact": d.get("availabilityImpact", "N/A"),
            "exploitability_score": entry.get("exploitabilityScore", "N/A"),
            "impact_score": entry.get("impactScore", "N/A"),
        }
    return None


def parse_cvss_v40(metrics):
    """Extract CVSS v4.0 info from NVD metrics block."""
    for entry in metrics.get("cvssMetricV40", []):
        d = entry.get("cvssData", {})
        return {
            "version": d.get("version", "4.0"),
            "vector": d.get("vectorString", "N/A"),
            "base_score": d.get("baseScore", "N/A"),
            "base_severity": d.get("baseSeverity", "N/A"),
        }
    return None


def parse_cvss_v2(metrics):
    """Extract CVSS v2 info from NVD metrics block."""
    for entry in metrics.get("cvssMetricV2", []):
        d = entry.get("cvssData", {})
        return {
            "version": d.get("version", "2.0"),
            "vector": d.get("vectorString", "N/A"),
            "base_score": d.get("baseScore", "N/A"),
            "severity": entry.get("baseSeverity", "N/A"),
            "exploitability_score": entry.get("exploitabilityScore", "N/A"),
            "impact_score": entry.get("impactScore", "N/A"),
        }
    return None


def parse_weaknesses(weaknesses_block):
    """Extract CWE ids and descriptions."""
    cwes = []
    for w in weaknesses_block:
        for desc in w.get("description", []):
            val = desc.get("value", "")
            if val:
                cwes.append(val)
    return cwes


def parse_references(refs_block):
    """Extract reference URLs with tags."""
    results = []
    for ref in refs_block:
        results.append({
            "url": ref.get("url", ""),
            "source": ref.get("source", ""),
            "tags": ref.get("tags", []),
        })
    return results


def parse_cpe(configurations):
    """Extract affected products (CPE match strings)."""
    products = []
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                entry = {
                    "criteria": match.get("criteria", ""),
                    "vulnerable": match.get("vulnerable", False),
                    "version_start": match.get("versionStartIncluding", match.get("versionStartExcluding", "")),
                    "version_end": match.get("versionEndIncluding", match.get("versionEndExcluding", "")),
                }
                products.append(entry)
    return products


def build_vuln_info(cve_id, nvd, epss, kev):
    """Combine all sources into a single structured dict."""
    info = {
        "cve_id": cve_id,
        "fetched_at": datetime.utcnow().isoformat() + "Z",
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }

    if not nvd:
        info["error"] = "CVE not found in NVD"
        return info

    # Descriptions
    descriptions = nvd.get("descriptions", [])
    info["description"] = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"),
        descriptions[0]["value"] if descriptions else "N/A",
    )

    # Dates
    info["published"] = nvd.get("published", "N/A")
    info["last_modified"] = nvd.get("lastModified", "N/A")
    info["vuln_status"] = nvd.get("vulnStatus", "N/A")

    # CVSS scores
    metrics = nvd.get("metrics", {})
    info["cvss_v4"] = parse_cvss_v40(metrics)
    info["cvss_v31"] = parse_cvss_v31(metrics)
    info["cvss_v2"] = parse_cvss_v2(metrics)

    # Primary score summary
    if info["cvss_v4"]:
        info["primary_score"] = info["cvss_v4"]["base_score"]
        info["primary_severity"] = info["cvss_v4"]["base_severity"]
        info["primary_version"] = "4.0"
    elif info["cvss_v31"]:
        info["primary_score"] = info["cvss_v31"]["base_score"]
        info["primary_severity"] = info["cvss_v31"]["base_severity"]
        info["primary_version"] = "3.1"
    elif info["cvss_v2"]:
        info["primary_score"] = info["cvss_v2"]["base_score"]
        info["primary_severity"] = info["cvss_v2"].get("severity", "N/A")
        info["primary_version"] = "2.0"
    else:
        info["primary_score"] = "N/A"
        info["primary_severity"] = "N/A"
        info["primary_version"] = "N/A"

    # Weaknesses / CWE
    info["cwes"] = parse_weaknesses(nvd.get("weaknesses", []))

    # References
    info["references"] = parse_references(nvd.get("references", []))

    # Affected products
    info["affected_products"] = parse_cpe(nvd.get("configurations", []))

    # EPSS
    if epss:
        info["epss"] = {
            "score": epss.get("epss", "N/A"),
            "percentile": epss.get("percentile", "N/A"),
            "date": epss.get("date", "N/A"),
        }
    else:
        info["epss"] = None

    # CISA KEV
    if kev:
        info["cisa_kev"] = {
            "in_kev": True,
            "vendor": kev.get("vendorProject", "N/A"),
            "product": kev.get("product", "N/A"),
            "vulnerability_name": kev.get("vulnerabilityName", "N/A"),
            "date_added": kev.get("dateAdded", "N/A"),
            "due_date": kev.get("dueDate", "N/A"),
            "required_action": kev.get("requiredAction", "N/A"),
            "known_ransomware_use": kev.get("knownRansomwareCampaignUse", "N/A"),
            "notes": kev.get("notes", ""),
        }
    else:
        info["cisa_kev"] = {"in_kev": False}

    return info


# ---------------------------------------------------------------------------
# Console display
# ---------------------------------------------------------------------------

SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",  # red
    "HIGH": "\033[93m",      # yellow
    "MEDIUM": "\033[33m",    # orange-ish
    "LOW": "\033[92m",       # green
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def colorize_severity(severity):
    s = str(severity).upper()
    color = SEVERITY_COLORS.get(s, "")
    return f"{color}{BOLD}{s}{RESET}" if color else s


def print_section(title):
    print(f"\n{BOLD}{'─' * 60}{RESET}")
    print(f"{BOLD}  {title}{RESET}")
    print(f"{BOLD}{'─' * 60}{RESET}")


def display_vuln(info):
    """Pretty-print vulnerability info to the console."""
    if "error" in info:
        print(f"\n[!] {info['error']}")
        return

    print_section(f"🔍  {info['cve_id']}")

    # Severity banner
    score = info.get("primary_score", "N/A")
    sev = info.get("primary_severity", "N/A")
    ver = info.get("primary_version", "")
    print(f"  Score: {BOLD}{score}{RESET}  |  Severity: {colorize_severity(sev)}  |  CVSS {ver}")
    print(f"  Status: {info.get('vuln_status', 'N/A')}")
    print(f"  Published: {info.get('published', 'N/A')}")
    print(f"  Last Modified: {info.get('last_modified', 'N/A')}")

    # Description
    print_section("Description")
    desc = info.get("description", "N/A")
    for line in textwrap.wrap(desc, width=76):
        print(f"  {line}")

    # CVSS details
    for label, key in [("CVSS v4.0", "cvss_v4"), ("CVSS v3.1", "cvss_v31"), ("CVSS v2.0", "cvss_v2")]:
        data = info.get(key)
        if data:
            print_section(label)
            for k, v in data.items():
                print(f"  {k.replace('_', ' ').title():30s}: {v}")

    # CWE
    cwes = info.get("cwes", [])
    if cwes:
        print_section("Weaknesses (CWE)")
        for c in cwes:
            print(f"  - {c}")

    # EPSS
    epss = info.get("epss")
    if epss:
        print_section("EPSS (Exploit Prediction)")
        pct = epss.get("percentile", "N/A")
        sc = epss.get("score", "N/A")
        try:
            sc_fmt = f"{float(sc) * 100:.2f}%"
        except (ValueError, TypeError):
            sc_fmt = sc
        try:
            pct_fmt = f"{float(pct) * 100:.1f}th percentile"
        except (ValueError, TypeError):
            pct_fmt = pct
        print(f"  Score: {sc_fmt}  |  Percentile: {pct_fmt}  |  Date: {epss.get('date', 'N/A')}")

    # CISA KEV
    kev = info.get("cisa_kev", {})
    print_section("CISA Known Exploited Vulnerabilities")
    if kev.get("in_kev"):
        print(f"  ⚠️  IN CISA KEV CATALOG — active exploitation known")
        print(f"  Vendor: {kev.get('vendor', 'N/A')}")
        print(f"  Product: {kev.get('product', 'N/A')}")
        print(f"  Name: {kev.get('vulnerability_name', 'N/A')}")
        print(f"  Date Added: {kev.get('date_added', 'N/A')}")
        print(f"  Remediation Due: {kev.get('due_date', 'N/A')}")
        print(f"  Required Action: {kev.get('required_action', 'N/A')}")
        print(f"  Ransomware Use: {kev.get('known_ransomware_use', 'N/A')}")
        if kev.get("notes"):
            print(f"  Notes: {kev['notes']}")
    else:
        print("  Not listed in CISA KEV catalog.")

    # Affected products
    products = info.get("affected_products", [])
    if products:
        print_section(f"Affected Products ({len(products)})")
        for p in products[:30]:
            cpe = p.get("criteria", "")
            vs = p.get("version_start", "")
            ve = p.get("version_end", "")
            version_range = ""
            if vs or ve:
                version_range = f"  [{vs or '*'} → {ve or '*'}]"
            print(f"  - {cpe}{version_range}")
        if len(products) > 30:
            print(f"  ... and {len(products) - 30} more")

    # References
    refs = info.get("references", [])
    if refs:
        print_section(f"References ({len(refs)})")
        for r in refs:
            tags = ", ".join(r.get("tags", []))
            tag_str = f"  ({tags})" if tags else ""
            print(f"  - {r['url']}{DIM}{tag_str}{RESET}")

    print(f"\n{DIM}Source: {info.get('source_url', '')}{RESET}")
    print(f"{DIM}Fetched: {info.get('fetched_at', '')}{RESET}\n")


# ---------------------------------------------------------------------------
# Report generators
# ---------------------------------------------------------------------------

def report_json(info, path):
    """Write JSON report."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2, ensure_ascii=False)


def report_markdown(info, path):
    """Write Markdown report."""
    lines = []
    cve = info.get("cve_id", "Unknown")
    lines.append(f"# Vulnerability Report: {cve}\n")
    lines.append(f"**Generated:** {info.get('fetched_at', 'N/A')}  ")
    lines.append(f"**Source:** [{cve}]({info.get('source_url', '')})\n")

    if "error" in info:
        lines.append(f"> **Error:** {info['error']}\n")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return

    # Summary
    lines.append("## Summary\n")
    lines.append(f"| Field | Value |")
    lines.append(f"|-------|-------|")
    lines.append(f"| **CVE ID** | {cve} |")
    lines.append(f"| **Score** | {info.get('primary_score', 'N/A')} (CVSS {info.get('primary_version', '')}) |")
    lines.append(f"| **Severity** | **{info.get('primary_severity', 'N/A')}** |")
    lines.append(f"| **Status** | {info.get('vuln_status', 'N/A')} |")
    lines.append(f"| **Published** | {info.get('published', 'N/A')} |")
    lines.append(f"| **Last Modified** | {info.get('last_modified', 'N/A')} |")
    cwes = info.get("cwes", [])
    if cwes:
        lines.append(f"| **CWE** | {', '.join(cwes)} |")
    epss = info.get("epss")
    if epss:
        try:
            sc = f"{float(epss['score']) * 100:.2f}%"
        except (ValueError, TypeError):
            sc = epss.get("score", "N/A")
        try:
            pct = f"{float(epss['percentile']) * 100:.1f}%"
        except (ValueError, TypeError):
            pct = epss.get("percentile", "N/A")
        lines.append(f"| **EPSS Score** | {sc} (percentile: {pct}) |")
    kev = info.get("cisa_kev", {})
    lines.append(f"| **CISA KEV** | {'YES — actively exploited' if kev.get('in_kev') else 'No'} |")
    lines.append("")

    # Description
    lines.append("## Description\n")
    lines.append(info.get("description", "N/A"))
    lines.append("")

    # CVSS details
    for label, key in [("CVSS v4.0", "cvss_v4"), ("CVSS v3.1", "cvss_v31"), ("CVSS v2.0", "cvss_v2")]:
        data = info.get(key)
        if data:
            lines.append(f"## {label}\n")
            lines.append("| Metric | Value |")
            lines.append("|--------|-------|")
            for k, v in data.items():
                lines.append(f"| {k.replace('_', ' ').title()} | {v} |")
            lines.append("")

    # CISA KEV
    if kev.get("in_kev"):
        lines.append("## CISA Known Exploited Vulnerability\n")
        lines.append(f"| Field | Value |")
        lines.append(f"|-------|-------|")
        for k in ["vendor", "product", "vulnerability_name", "date_added", "due_date",
                   "required_action", "known_ransomware_use", "notes"]:
            v = kev.get(k, "")
            if v:
                lines.append(f"| {k.replace('_', ' ').title()} | {v} |")
        lines.append("")

    # Affected products
    products = info.get("affected_products", [])
    if products:
        lines.append(f"## Affected Products ({len(products)})\n")
        lines.append("| CPE Criteria | Version Range |")
        lines.append("|-------------|---------------|")
        for p in products:
            vs = p.get("version_start", "")
            ve = p.get("version_end", "")
            vr = f"{vs or '*'} → {ve or '*'}" if (vs or ve) else "—"
            lines.append(f"| `{p.get('criteria', '')}` | {vr} |")
        lines.append("")

    # References
    refs = info.get("references", [])
    if refs:
        lines.append(f"## References ({len(refs)})\n")
        for r in refs:
            tags = ", ".join(r.get("tags", []))
            tag_str = f" ({tags})" if tags else ""
            lines.append(f"- [{r['url']}]({r['url']}){tag_str}")
        lines.append("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def report_csv(info, path):
    """Write CSV report — one row per CVE, flattened."""
    flat = {
        "cve_id": info.get("cve_id"),
        "description": info.get("description", ""),
        "published": info.get("published", ""),
        "last_modified": info.get("last_modified", ""),
        "vuln_status": info.get("vuln_status", ""),
        "primary_score": info.get("primary_score", ""),
        "primary_severity": info.get("primary_severity", ""),
        "cvss_version": info.get("primary_version", ""),
        "cwes": "; ".join(info.get("cwes", [])),
        "epss_score": "",
        "epss_percentile": "",
        "cisa_kev": str(info.get("cisa_kev", {}).get("in_kev", False)),
        "affected_products": "; ".join(
            p.get("criteria", "") for p in info.get("affected_products", [])
        ),
        "references": "; ".join(
            r.get("url", "") for r in info.get("references", [])
        ),
    }
    epss = info.get("epss")
    if epss:
        flat["epss_score"] = epss.get("score", "")
        flat["epss_percentile"] = epss.get("percentile", "")

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=flat.keys())
        writer.writeheader()
        writer.writerow(flat)


def report_pdf(info, path):
    """Write PDF report. Requires fpdf2 (pip install fpdf2)."""
    try:
        from fpdf import FPDF
    except ImportError:
        print("[!] PDF output requires 'fpdf2'. Installing ...", file=sys.stderr)
        import subprocess
        subprocess.check_call([sys.executable, "-m", "pip", "install", "fpdf2", "-q"])
        from fpdf import FPDF

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Title
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, f"Vulnerability Report: {info.get('cve_id', 'Unknown')}", ln=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(0, 5, f"Generated: {info.get('fetched_at', 'N/A')}  |  Source: {info.get('source_url', '')}", ln=True)
    pdf.ln(4)

    if "error" in info:
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 10, info["error"], ln=True)
        pdf.output(path)
        return

    def heading(text):
        pdf.set_font("Helvetica", "B", 13)
        pdf.ln(3)
        pdf.cell(0, 8, text, ln=True)
        pdf.set_draw_color(100, 100, 100)
        pdf.line(10, pdf.get_y(), 200, pdf.get_y())
        pdf.ln(2)

    def kv(key, value):
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(55, 6, key + ":", align="R")
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(0, 6, "  " + str(value))

    # Summary
    heading("Summary")
    kv("CVE ID", info.get("cve_id", ""))
    kv("Score", f"{info.get('primary_score', 'N/A')} (CVSS {info.get('primary_version', '')})")
    kv("Severity", info.get("primary_severity", "N/A"))
    kv("Status", info.get("vuln_status", "N/A"))
    kv("Published", info.get("published", "N/A"))
    kv("Last Modified", info.get("last_modified", "N/A"))
    cwes = info.get("cwes", [])
    if cwes:
        kv("CWE", ", ".join(cwes))
    epss = info.get("epss")
    if epss:
        try:
            sc = f"{float(epss['score']) * 100:.2f}%"
        except (ValueError, TypeError):
            sc = str(epss.get("score", "N/A"))
        kv("EPSS", sc)
    kev = info.get("cisa_kev", {})
    kv("CISA KEV", "YES - actively exploited" if kev.get("in_kev") else "No")

    # Description
    heading("Description")
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 5, info.get("description", "N/A"))

    # CVSS detail tables
    for label, key in [("CVSS v4.0", "cvss_v4"), ("CVSS v3.1", "cvss_v31"), ("CVSS v2.0", "cvss_v2")]:
        data = info.get(key)
        if data:
            heading(label)
            for k, v in data.items():
                kv(k.replace("_", " ").title(), str(v))

    # CISA KEV detail
    if kev.get("in_kev"):
        heading("CISA KEV Detail")
        for k in ["vendor", "product", "vulnerability_name", "date_added",
                   "due_date", "required_action", "known_ransomware_use", "notes"]:
            v = kev.get(k, "")
            if v:
                kv(k.replace("_", " ").title(), str(v))

    # Affected products
    products = info.get("affected_products", [])
    if products:
        heading(f"Affected Products ({len(products)})")
        pdf.set_font("Courier", "", 8)
        for p in products[:50]:
            cpe = p.get("criteria", "")
            vs = p.get("version_start", "")
            ve = p.get("version_end", "")
            vr = f"  [{vs or '*'} - {ve or '*'}]" if (vs or ve) else ""
            pdf.multi_cell(0, 4, f"  {cpe}{vr}")
        if len(products) > 50:
            pdf.cell(0, 5, f"  ... and {len(products) - 50} more", ln=True)

    # References
    refs = info.get("references", [])
    if refs:
        heading(f"References ({len(refs)})")
        pdf.set_font("Helvetica", "", 9)
        for r in refs:
            tags = ", ".join(r.get("tags", []))
            tag_str = f"  ({tags})" if tags else ""
            pdf.multi_cell(0, 5, f"  {r['url']}{tag_str}")

    pdf.output(path)


REPORT_WRITERS = {
    ".json": report_json,
    ".md": report_markdown,
    ".csv": report_csv,
    ".pdf": report_pdf,
}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="get_vuln",
        description="Fetch comprehensive vulnerability information from NVD, EPSS, and CISA KEV.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              python3 get_vuln.py --id CVE-2024-3094
              python3 get_vuln.py --id CVE-2024-3094 --report -o report.md
              python3 get_vuln.py --id CVE-2024-3094 --report -o report.json
              python3 get_vuln.py --id CVE-2024-3094 --report -o output.pdf
              python3 get_vuln.py --id CVE-2024-3094 --report -o data.csv
              python3 get_vuln.py --id CVE-2024-3094 --api-key YOUR_KEY
        """),
    )
    parser.add_argument("--id", required=True, help="Vulnerability ID (e.g. CVE-2024-3094)")
    parser.add_argument("--report", action="store_true", help="Generate a report file (requires -o)")
    parser.add_argument("-o", "--output", metavar="FILE", help="Output file path (.json, .md, .csv, .pdf)")
    parser.add_argument("--api-key", metavar="KEY", help="NVD API key (optional, increases rate limit)")

    args = parser.parse_args()

    cve_id = args.id.strip().upper()

    # Validate CVE format loosely
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve_id):
        print(f"[!] Warning: '{cve_id}' may not be a valid CVE ID format (expected CVE-YYYY-NNNNN).",
              file=sys.stderr)

    if args.report and not args.output:
        parser.error("--report requires -o / --output (e.g. -o report.md)")

    if args.output:
        ext = os.path.splitext(args.output)[1].lower()
        if ext not in REPORT_WRITERS:
            parser.error(f"Unsupported output format '{ext}'. Use: {', '.join(REPORT_WRITERS.keys())}")

    # Fetch from all sources
    nvd = fetch_nvd(cve_id, api_key=args.api_key)
    epss = fetch_epss(cve_id)
    kev = fetch_cisa_kev(cve_id)

    # Build unified info
    info = build_vuln_info(cve_id, nvd, epss, kev)

    # Display to console
    display_vuln(info)

    # Write report if requested
    if args.report and args.output:
        ext = os.path.splitext(args.output)[1].lower()
        writer = REPORT_WRITERS[ext]
        writer(info, args.output)
        print(f"[✓] Report saved to: {os.path.abspath(args.output)}")


if __name__ == "__main__":
    main()
