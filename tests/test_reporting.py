"""Tests for colourful segmented CLI, HTML, OOXML DOCX, and vector PDF reporting."""

from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile
import zlib

from endpointgalaxy import reporting
from endpointgalaxy.models import ValidationCategory
from endpointgalaxy.utils import configure_colors, strip_ansi


def _sample_report_data() -> dict:
    return {
        "tool": "EndpointGalaxy",
        "version": "4.2.1",
        "target": "example.com",
        "company": "Acme Security Inc.",
        "mode": "both",
        "generated_at": "2026-12-13T17:15:00+00:00",
        "summary": {
            "valid_resolved": 2,
            "valid_unresolved": 1,
            "potential_wildcard": 1,
            "rejected_candidates": 2,
            "company_domains": 1,
            "probed_hosts": 2,
            "in_scope_endpoints": 4,
            "company_candidate_endpoints": 1,
            "excluded_endpoints": 1,
            "sensitive_files": 1,
            "takeover_findings": 1,
            "endpoint_stats": {
                "total_urls_discovered": 6,
                "unique_urls": 5,
                "in_scope_urls": 4,
                "company_candidate_urls": 1,
                "historical_urls": 3,
                "live_responsive_urls": 2,
                "http_403_responses": 1,
                "other_http_error_responses": 0,
                "javascript_files": 1,
                "potentially_sensitive_endpoints": 1,
                "invalid_urls_removed": 1,
                "out_of_scope_excluded": 1,
            },
        },
        "source_counts": {"crt.sh": 4, "subfinder": 2},
        "preflight": [
            {
                "key_name": "shodan",
                "service": "Shodan",
                "env_var": "SHODAN_API_KEY",
                "masked_key": "abcd****wxyz",
                "status": "Valid",
                "detail": "authenticated successfully",
                "enabled_for_scan": True,
            },
        ],
        "domain_hosts": [
            {"host": "api.example.com", "status_label": "200", "http_status": 200, "probe_status": "tested", "error": ""},
            {"host": "admin.example.com", "status_label": "403", "http_status": 403, "probe_status": "tested", "error": ""},
        ],
        "company_domains": [
            {
                "domain": "acme-cloud.com",
                "dns_status": "RESOLVED",
                "http_status": 200,
                "confidence": "high",
                "resolved_ips": ["203.0.113.50"],
                "sources": ["crt.sh/org"],
            }
        ],
        "takeover_findings": [
            {
                "subdomain": "docs.example.com",
                "parent_domain": "example.com",
                "dns_records": {"status": "RESOLVED", "cnames": ["old-org.github.io"]},
                "cname_target": "old-org.github.io",
                "provider": "GitHub Pages",
                "http_status": 404,
                "http_evidence": "There isn't a GitHub Pages site here.",
                "detection_source": "dns_cname+http_fingerprint",
                "confidence": "high",
                "reason": "Dangling CNAME points to unclaimed GitHub Pages site.",
                "remediation": "Remove the CNAME record.",
            }
        ],
        "subdomains": {
            ValidationCategory.VALID_RESOLVED: [
                {
                    "domain": "api.example.com",
                    "scope": "target_subdomain",
                    "dns_status": "RESOLVED",
                    "http_status": 200,
                    "confidence": "high",
                    "first_seen": "2024-01-01T00:00:00Z",
                    "resolved_ips": ["203.0.113.10"],
                    "cname_targets": [],
                    "sources": ["crt.sh", "subfinder"],
                },
                {
                    "domain": "admin.example.com",
                    "scope": "target_subdomain",
                    "dns_status": "RESOLVED",
                    "http_status": 403,
                    "confidence": "medium",
                    "first_seen": "",
                    "resolved_ips": ["203.0.113.11"],
                    "cname_targets": [],
                    "sources": ["crt.sh"],
                },
            ],
            ValidationCategory.VALID_UNRESOLVED: [
                {
                    "domain": "stale.example.com",
                    "scope": "target_subdomain",
                    "dns_status": "NXDOMAIN",
                    "sources": ["crt.sh"],
                }
            ],
            ValidationCategory.POTENTIAL_WILDCARD: [
                {
                    "domain": "wc.example.com",
                    "scope": "target_subdomain",
                    "wildcard_reason": "matches_wildcard_ip",
                    "resolved_ips": ["198.51.100.77"],
                    "sources": ["bruteforce"],
                }
            ],
            ValidationCategory.REJECTED: [
                {"raw": "<script>bad.example.com", "source": "otx", "reason": "invalid_characters"},
                {"raw": "unrelated.org", "source": "crt.sh", "reason": "out_of_scope"},
            ],
        },
        "endpoints": {
            "in_scope": [
                "https://api.example.com/v1/users",
                "https://api.example.com/static/app.js",
                "https://admin.example.com/.env",
                "https://admin.example.com/panel\x00test",  # control byte must be safely stripped from DOCX/PDF
            ],
            "company_candidates": ["https://acme-cloud.com/login"],
            "excluded": ["https://thirdparty.net/tracker.js"],
            "sensitive": [],
            "sensitive_findings": [
                {
                    "url": "https://admin.example.com/.env",
                    "category": "configuration_and_environment",
                    "confidence": "high",
                    "score": 95,
                    "reason": "dotenv environment file",
                    "matched_indicators": ["filename:.env"],
                    "sources": ["wayback_cdx"],
                    "http_status": 403,
                }
            ],
            "alive": ["200\thttps://api.example.com/v1/users", "403\thttps://admin.example.com/.env"],
            "alive_detailed": [
                {"url": "https://api.example.com/v1/users", "status_label": "200", "http_status": 200, "probe_status": "tested", "error": ""},
                {"url": "https://admin.example.com/.env", "status_label": "403", "http_status": 403, "probe_status": "tested", "error": ""},
            ],
            "javascript_urls": [
                {"url": "https://api.example.com/static/app.js", "http_status": 200, "sources": ["CommonCrawl"]},
            ],
            "tool_counts": {"wayback_cdx": 3, "CommonCrawl": 2},
            "source_errors": {},
            "detailed": [
                {
                    "url": "https://api.example.com/v1/users",
                    "scope_class": "in_scope",
                    "is_js": False,
                    "http_status": 200,
                    "probe_status": "tested",
                    "first_seen": "2024-05-01T00:00:00Z",
                    "sources": ["wayback_cdx"],
                },
                {
                    "url": "https://admin.example.com/.env",
                    "scope_class": "in_scope",
                    "is_js": False,
                    "http_status": 403,
                    "probe_status": "tested",
                    "first_seen": "",
                    "sources": ["wayback_cdx"],
                },
            ],
        },
    }


def test_cli_segmented_report_colors_and_plain(capsys):
    data = _sample_report_data()
    configure_colors(True)
    try:
        reporting.print_segmented_cli_report(data, quiet=False, verbose=True)
        colored_out = capsys.readouterr().out
        assert "\x1b[" in colored_out
        plain = strip_ansi(colored_out)
        for marker in (
            "SCAN REPORT SUMMARY",
            "DOMAINS & SUBDOMAINS (SEGMENTED)",
            "[3A] Valid & DNS-Resolved",
            "[3B] Live Host HTTP Probe Results",
            "[3C] Company-Associated Domains",
            "[3E] Potential Wildcard Subdomains",
            "[3F] Rejected / Invalid Candidates",
            "SUBDOMAIN TAKEOVER INDICATORS",
            "SENSITIVE URL ANALYSIS",
            "ENDPOINT DISCOVERY & BREAKDOWN",
            "docs.example.com",
            "acme-cloud.com",
            "https://admin.example.com/.env",
            "https://thirdparty.net/tracker.js",
        ):
            assert marker in plain
    finally:
        configure_colors(None)


def test_html_report_is_colourful_escaped_and_segmented():
    html_out = reporting.render_html_report(_sample_report_data())
    assert html_out.startswith("<!DOCTYPE html>")
    assert "&lt;script&gt;bad.example.com" in html_out
    assert "<script>bad.example.com" not in html_out
    assert "badge-good" in html_out and "badge-danger" in html_out and "badge-warn" in html_out
    for heading in (
        "1. Preflight, Discovery Sources &amp; Diagnostics",
        "2. Domains &amp; Subdomains (Segmented)",
        "3. Subdomain Takeover Indicators",
        "4. Context-Aware Sensitive URL Findings",
        "5. JavaScript Secrets &amp; Exposed Keys",
        "6. Endpoint Discovery &amp; Classification",
    ):
        assert heading in html_out


def test_docx_report_valid_ooxml_zip_and_colorful_shading(tmp_path):
    docx_bytes = reporting.build_docx_bytes(_sample_report_data())
    out_file = tmp_path / "report.docx"
    out_file.write_bytes(docx_bytes)

    with zipfile.ZipFile(out_file, "r") as zf:
        names = set(zf.namelist())
        assert {"[Content_Types].xml", "_rels/.rels", "word/_rels/document.xml.rels", "word/styles.xml", "word/document.xml"} <= names
        for name in names:
            ET.fromstring(zf.read(name))
        doc_xml = zf.read("word/document.xml").decode("utf-8")

    assert "EndpointGalaxy Security Reconnaissance Report" in doc_xml
    assert "api.example.com" in doc_xml
    assert "docs.example.com" in doc_xml
    assert "DCFCE7" in doc_xml  # green good fill
    assert "FEE2E2" in doc_xml  # red high/danger fill
    assert "FEF3C7" in doc_xml  # amber warn fill
    assert "1E293B" in doc_xml  # dark table header fill


def test_pdf_report_valid_multipage_vector_graphics_and_xref():
    # Generate enough endpoints to force multiple pages cleanly
    data = _sample_report_data()
    data["endpoints"]["detailed"] = [
        {
            "url": f"https://api.example.com/v1/resource/{i}/item",
            "scope_class": "in_scope",
            "is_js": (i % 5 == 0),
            "http_status": 200 if i % 2 == 0 else 403,
            "probe_status": "tested",
            "first_seen": "2024-01-01T00:00:00Z",
            "sources": ["wayback_cdx"],
        }
        for i in range(60)
    ]

    pdf_bytes = reporting.build_pdf_bytes(data)
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert pdf_bytes.endswith(b"%%EOF\n")
    assert b"\nxref\n" in pdf_bytes
    assert b"/Count " in pdf_bytes

    # Decompress streams to confirm text + RGB color commands rendered across multiple pages
    streams = []
    pos = 0
    while True:
        s_idx = pdf_bytes.find(b"stream\n", pos)
        if s_idx == -1:
            break
        e_idx = pdf_bytes.find(b"\nendstream", s_idx)
        comp = pdf_bytes[s_idx + 7: e_idx]
        streams.append(zlib.decompress(comp).decode("latin-1"))
        pos = e_idx + 10

    assert len(streams) >= 2
    joined = "\n".join(streams)
    assert "EndpointGalaxy Security Reconnaissance Report" in joined
    assert "Page 1 of " in joined
    assert f"Page {len(streams)} of {len(streams)}" in joined
    assert "api.example.com" in joined
    assert " re f" in joined


def test_write_all_reports_creates_only_expected_formats_atomically(tmp_path):
    paths = reporting.write_all_reports(tmp_path, _sample_report_data())
    assert set(p.name for p in paths.values()) == {"report.html", "report.docx", "report.pdf"}
    assert [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []
    for p in paths.values():
        assert p.is_file() and p.stat().st_size > 500


def test_potentially_vulnerable_or_interesting_appears_at_top_and_ranks_findings(capsys):
    data = _sample_report_data()
    data["endpoints"]["js_secrets"] = [
        {"severity": "critical", "secret_type": "Private Key", "masked_value": "-----***KEY", "line_number": 3, "url": "https://api.example.com/key.pem"},
    ]
    data["endpoints"]["file_paths"] = [
        {"category": "config_file", "file_path": "/etc/nginx/nginx.conf", "source_url": "https://api.example.com/app.js"},
    ]
    data["endpoints"]["javascript_urls"] = [
        {"url": "https://api.example.com/static/app.js", "http_status": 200, "sources": ["CommonCrawl"]},
        {"url": "https://api.example.com/static/config.js.map", "http_status": 200, "sources": ["live_crawler"]},
    ]
    data["recon"] = {
        "enabled": True,
        "whois": {"vulnerabilities": [{"severity": "medium", "check": "Missing Lock", "detail": "No transfer lock"}]},
        "dns_mx_audit": {"vulnerabilities": [{"severity": "high", "check": "SPF +all", "detail": "Permissive SPF"}]},
        "reverse_ip": [{"ip": "203.0.113.10", "cves": ["CVE-2024-9999"]}],
        "github_recon": {
            "secret_findings": [
                {"tool": "trufflehog", "repository": "acme/web", "file": ".env", "secret_type": "API Key", "verified": True, "masked_value": "tok_***999"},
            ],
        },
        "port_scan": {
            "scans": [{
                "ip": "203.0.113.10",
                "open_ports": [
                    {"port": 6379, "protocol": "tcp", "state": "open", "service": "redis", "version": "7.0"},
                    {"port": 8080, "protocol": "tcp", "state": "open", "service": "http-proxy", "version": ""},
                    {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "version": ""},
                ],
            }],
        },
        "extended_passive": {
            "tls_audit": {"issues": [{"severity": "high", "host": "api.example.com", "check": "Weak TLS", "detail": "TLSv1.0"}]},
            "http_security": {"issues": [{"severity": "medium", "host": "api.example.com", "check": "Missing CSP", "detail": "No CSP header"}]},
            "cloud_references": {
                "cloud_buckets": [{"provider": "AWS S3", "reference": "acme-backups.s3.amazonaws.com", "source": "https://api.example.com"}],
                "external_workspace_links": [{"service": "Notion", "url": "https://acme.notion.site/wiki", "source": "https://api.example.com"}],
            },
            "external_dev_footprint": [{"platform": "npm", "name": "@acme/sdk", "url": "https://www.npmjs.com/package/@acme/sdk", "detail": "public pkg"}],
            "well_known": {
                "sensitive_robots_paths": ["/internal/admin"],
                "shodan_favicon_query": "http.favicon.hash:123456",
            },
            "osint_pivots": {"high_value_subdomains": [{"subdomain": "admin.example.com", "keywords": "admin"}]},
        },
    }

    highlights = reporting.build_juicy_highlights(data)
    ranks = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    assert len(highlights) >= 18
    assert [ranks[h["priority"]] for h in highlights] == sorted(ranks[h["priority"]] for h in highlights)
    assert highlights[0]["priority"] == "Critical"
    cats = {h["category"] for h in highlights}
    assert {
        "Subdomain Takeover",
        "Exposed Secret / Key",
        "GitHub Secret",
        "Passive CVE",
        "Open Port (Nmap)",
        "Sensitive URL",
        "WHOIS Risk",
        "DNS / MX Risk",
        "TLS / SSL Issue",
        "HTTP Security",
        "Cloud Bucket Ref",
        "Workspace Link",
        "External Dev Asset",
        "Robots Disallow",
        "Favicon Hash Pivot",
        "Protected / Error Host",
        "Interesting JS Asset",
        "Leaked File Path",
        "High-Value Host",
    } <= cats
    port_prios = {h["target"]: h["priority"] for h in highlights if h["category"] == "Open Port (Nmap)"}
    assert port_prios["203.0.113.10:6379/tcp"] == "High"
    assert port_prios["203.0.113.10:8080/tcp"] == "Medium"
    assert port_prios["203.0.113.10:443/tcp"] == "Low"
    assert reporting._tone_for_value("Exposed Secret / Key") == "danger"
    assert reporting._tone_for_value("Cloud Bucket Ref") == "purple"
    assert reporting._tone_for_value("Sensitive URL") == "warn"
    assert reporting._tone_for_value("Open Port (Nmap)") == "info"

    # CLI: appears BEFORE Preflight & Segment 1, with colorized severity summary strip
    configure_colors(True)
    try:
        reporting.print_segmented_cli_report(data, quiet=False)
        cli_colored = capsys.readouterr().out
    finally:
        configure_colors(None)
    assert "\x1b[" in cli_colored
    cli_plain = strip_ansi(cli_colored)
    assert "Critical:" in cli_plain and "High:" in cli_plain and "Medium:" in cli_plain
    assert cli_plain.index("POTENTIALLY VULNERABLE OR INTERESTING") < cli_plain.index("PREFLIGHT, TOOL INVENTORY & DIAGNOSTICS")

    # HTML: appears immediately after Overview & BEFORE Section 1, with sev-strip
    html_out = reporting.render_html_report(data)
    assert 'id="sec-juicy"' in html_out
    assert 'class="sev-strip"' in html_out
    assert html_out.index("0. Potentially Vulnerable or Interesting") < html_out.index("1. Preflight, Discovery Sources &amp; Diagnostics")

    # DOCX: valid XML, appears once & BEFORE Section 1, with colored severity strip
    import io
    docx_bytes = reporting.build_docx_bytes(data)
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    ET.fromstring(doc_xml)
    assert doc_xml.count("0. Potentially Vulnerable or Interesting") == 1
    assert "Critical: " in doc_xml and "F3E8FF" in doc_xml
    assert doc_xml.index("0. Potentially Vulnerable or Interesting") < doc_xml.index("1. Preflight, Discovery Sources &amp; Diagnostics")

    # PDF: appears BEFORE Section 1
    pdf_bytes = reporting.build_pdf_bytes(data)
    streams = []
    pos = 0
    while True:
        s_idx = pdf_bytes.find(b"stream\n", pos)
        if s_idx == -1:
            break
        e_idx = pdf_bytes.find(b"\nendstream", s_idx)
        streams.append(zlib.decompress(pdf_bytes[s_idx + 7: e_idx]).decode("latin-1"))
        pos = e_idx + 10
    joined = "\n".join(streams)
    assert joined.index("0. Potentially Vulnerable or Interesting") < joined.index("1. Preflight, Discovery Sources & Diagnostics")
