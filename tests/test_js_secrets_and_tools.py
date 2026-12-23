"""Tests for startup missing-tools visibility and JavaScript secret/key detection."""

from __future__ import annotations

import http.server
import json
import threading
import zipfile

from endpointgalaxy import endpoints, engine, js_secrets
from endpointgalaxy.cli import main
from endpointgalaxy.dns_engine import MultiResolver
from endpointgalaxy.models import DnsStatus, EndpointRecord, SourceFetchResult


def test_startup_prints_both_available_and_missing_tools(monkeypatch, capsys, tmp_path, clean_env):
    monkeypatch.setattr(engine, "fetch_crtsh", lambda *a, **kw: ["api.example.com"])
    for fn_name in (
        "fetch_hackertarget", "fetch_certspotter", "fetch_rapiddns", "fetch_bufferover",
        "fetch_threatminer", "fetch_threatcrowd", "fetch_alienvault_subdomains", "fetch_leakix",
        "fetch_anubis_db", "fetch_urlscan_subdomains", "fetch_wayback_subdomains",
    ):
        monkeypatch.setattr(engine, fn_name, lambda *a, **kw: [])
    monkeypatch.setattr(engine, "attempt_zone_transfer", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "bruteforce_subdomains", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "permutation_scan", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "resolve_host_to_ips", lambda *a, **kw: [])
    monkeypatch.setattr(
        engine,
        "MultiResolver",
        lambda *a, **kw: MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, n, t: (DnsStatus.RESOLVED, ["203.0.113.10"]) if r == "A" else (DnsStatus.NO_DATA, [])),
    )

    # Simulate 'subfinder' & 'gau' installed, all remaining tools missing
    monkeypatch.setattr(
        "endpointgalaxy.utils.find_executable",
        lambda names: f"/usr/bin/{names[0]}" if any(x in ("subfinder", "gau") for x in names) else None,
    )

    out_dir = tmp_path / "tools_vis"
    rc = main([
        "example.com",
        "--mode", "subdomains",
        "--no-external-tools",
        "--no-http-probe",
        "--no-takeover",
        "--json",
        "-o", str(out_dir),
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "External tools available (2): gau, subfinder" in out
    assert "[WARNING] External tools missing" in out
    assert "[WARNING]   - Subdomain / Passive" in out
    assert "[WARNING]   - DNS / ASN / Recon" in out
    for missing in ("waybackurls", "hakrawler", "amass", "dnsx", "asnmap", "tlsx", "urlfinder"):
        assert missing in out

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert report["tool_inventory"]["available"] == ["gau", "subfinder"]
    assert "hakrawler" in report["tool_inventory"]["missing"]
    assert "waybackurls" in report["tool_inventory"]["missing"]
    assert any(d["name"] == "hakrawler" for d in report["tool_inventory"]["missing_details"])

    html_txt = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "External Tool Inventory" in html_txt
    assert "hakrawler" in html_txt


def test_scan_js_content_detects_secrets_masks_values_and_filters_noise():
    aws_raw = "AKIA" + "9X7M4K2P8Q3R6T5Z"
    aws_doc_example = "AKIA" + "IOSFODNN7EXAMPLE"
    google_raw = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGtQe0"
    gh_raw = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    stripe_raw = "sk_live_" + "51H9xY2eZvKYlo2C9R7abc123def456"
    db_pwd = "Sup3rS3cretP@ssw0rd!"
    db_uri = f"postgres://appuser:{db_pwd}@db.internal.example.com:5432/prod"
    generic_secret = "z9K4mPqR8xL2vN7wB5tC3yF6jH8dG1sA"

    # Also put benign placeholders and adjacent secrets on a minified single line
    js_body = "\n".join([
        f'const cfg={{aws:"{aws_raw}",gkey:"{google_raw}",gh:"{gh_raw}"}};',
        f'const stripeKey="{stripe_raw}";',
        f'const dsn="{db_uri}";',
        f'const client_secret = "{generic_secret}";',
        f'const doc_aws = "{aws_doc_example}";',
        'const dummy_api_key = "YOUR_API_KEY_EXAMPLE_PLACEHOLDER";',
        'const low_ent = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";',
    ])

    findings = js_secrets.scan_js_content(
        "https://app.example.com/static/config.js",
        js_body,
        http_status=200,
        sources=["wayback_cdx"],
    )
    types_found = {f.secret_type for f in findings}
    assert "AWS Access Key ID" in types_found
    assert "Google API Key" in types_found
    assert "GitHub Token" in types_found
    assert "Stripe Secret / Restricted Key" in types_found
    assert "Database URI with Credentials" in types_found
    assert "Hardcoded Secret / API Key Assignment" in types_found

    # Placeholders / documentation example keys / low-entropy repeated values must NOT trigger
    assert all("YOUR_API_KEY" not in f.context_snippet for f in findings)
    assert all("7EXAMPLE" not in f.context_snippet for f in findings)
    assert all("aaaa" not in f.masked_value for f in findings)

    # STRICT SECURITY INVARIANT: ZERO raw secret strings survive anywhere in output objects!
    serialized = json.dumps([f.to_dict() for f in findings])
    for secret in (aws_raw, google_raw, gh_raw, stripe_raw, db_pwd, generic_secret):
        assert secret not in serialized


def test_scan_js_content_detects_new_pathplunderer_parity_patterns():
    heroku = "12345678-9abc-def0-1234-567890abcdef"
    cf_tok = "Cf" + "9xLmN3qR7tW2pK8vF5jH1dC6gM4nZ0yUab12"
    dd_key = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    fb_key = "FB" + "x9LmN3qR7tW2pK8vF5jH1dC6gM4nZ0yU"
    body = "\n".join([
        f'heroku_api_key = "{heroku}"',
        f'cloudflare_token = "{cf_tok}"',
        f'datadog_key = "{dd_key}"',
        'const fb = "https://acme-prod.firebaseio.com";',
        f'{{"apiKey": "{fb_key}"}}',
    ])
    findings = js_secrets.scan_js_content("https://example.com/app.js", body)
    found_types = {f.secret_type for f in findings}
    assert "Heroku API Key" in found_types
    assert "Cloudflare API Token" in found_types
    assert "Datadog API Key" in found_types
    assert "Firebase Database URL" in found_types
    assert "Firebase Config API Key" in found_types
    serialized = json.dumps([f.to_dict() for f in findings])
    for raw in (heroku, cf_tok, dd_key, fb_key):
        assert raw not in serialized


def test_scan_js_secrets_skips_vendor_libs_404s_and_soft_html_pages():
    records = [
        EndpointRecord(url="https://app.example.com/assets/app.js", host="app.example.com", is_js=True, scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/assets/jquery-3.7.1.min.js", host="app.example.com", is_js=True, scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/assets/soft404.js", host="app.example.com", is_js=True, scope_class="in_scope"),
        EndpointRecord(url="https://app.example.com/assets/dead.js", host="app.example.com", is_js=True, scope_class="in_scope"),
        EndpointRecord(url="https://cdn.thirdparty.net/lib.js", host="cdn.thirdparty.net", is_js=True, scope_class="out_of_scope"),
    ]

    fetched = []
    real_gh = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"

    def fake_fetch(url: str, timeout: float):
        fetched.append(url)
        if url.endswith("app.js"):
            return 200, "application/javascript", f'window.__GH="{real_gh}";'
        if url.endswith("soft404.js"):
            return 200, "text/html; charset=utf-8", f"<!DOCTYPE html><html><body>404 {real_gh}</body></html>"
        return 404, "text/plain", ""

    findings = js_secrets.scan_js_secrets(records, fetch_js_fn=fake_fetch, quiet=True)
    assert "https://app.example.com/assets/jquery-3.7.1.min.js" not in fetched
    assert "https://cdn.thirdparty.net/lib.js" not in fetched
    assert len(findings) == 1
    assert findings[0].url == "https://app.example.com/assets/app.js"
    assert findings[0].secret_type == "GitHub Token"
    assert real_gh not in findings[0].masked_value
    assert real_gh not in findings[0].context_snippet


def test_localhost_js_secret_end_to_end_scan_and_reports(monkeypatch, capsys, tmp_path):
    """End-to-end localhost HTTP server serving a JS file with an embedded secret across CLI/HTML/DOCX/PDF/JSON."""
    sample_google = "AIza" + "SyB9xLmN3qR7tW2pK8vF5jH1dC6gM4nZ0yU"

    class JsHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript" if self.path.endswith(".js") else "text/html")
            self.end_headers()

        def do_GET(self):
            if self.path == "/static/bundle.js":
                payload = f'export const GOOGLE_KEY = "{sample_google}";\n'.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>ok</body></html>")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), JsHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        js_url = f"http://127.0.0.1:{port}/static/bundle.js"
        findings = js_secrets.scan_js_secrets(
            [EndpointRecord(url=js_url, host="127.0.0.1", is_js=True, scope_class="in_scope")],
            quiet=True,
        )
        assert len(findings) == 1
        assert findings[0].secret_type == "Google API Key"
        assert findings[0].masked_value.startswith("AIz") and "*" in findings[0].masked_value
        assert sample_google not in findings[0].masked_value
        assert sample_google not in findings[0].context_snippet
    finally:
        server.shutdown()
        server.server_close()

    # Verify full engine integration surfaces JS secrets & masks raw secret in all generated reports
    out_dir = tmp_path / "js_e2e"
    monkeypatch.setattr(engine, "MultiResolver", lambda *a, **kw: MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, n, t: (DnsStatus.RESOLVED, ["203.0.113.10"]) if r == "A" else (DnsStatus.NO_DATA, [])))
    monkeypatch.setattr(endpoints, "fetch_wayback_cdx_detailed", lambda *a, **kw: SourceFetchResult("wayback_cdx", True, items=["https://example.com/static/app.js"]))
    monkeypatch.setattr(endpoints, "fetch_commoncrawl_detailed", lambda *a, **kw: SourceFetchResult("CommonCrawl", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_otx_full", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_urlscan", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_robots_and_sitemaps", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "gather_domains_detailed", lambda *a, **kw: [])
    monkeypatch.setattr(js_secrets, "_default_fetch_js", lambda u, timeout=10.0: (200, "application/javascript", f'const key="{sample_google}";'))

    rc = main([
        "example.com",
        "--mode", "endpoints",
        "--no-external-tools",
        "--no-takeover",
        "--json",
        "-o", str(out_dir),
    ])
    assert rc == 0
    cli_out = capsys.readouterr().out
    assert "JAVASCRIPT SECRETS & KEYS (MASKED)" in cli_out
    assert "Google API Key" in cli_out
    assert sample_google not in cli_out

    report_json = (out_dir / "report.json").read_text(encoding="utf-8")
    assert "Google API Key" in report_json
    assert sample_google not in report_json

    html_txt = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "5. JavaScript Secrets &amp; Exposed Keys" in html_txt
    assert "Google API Key" in html_txt
    assert sample_google not in html_txt

    with zipfile.ZipFile(out_dir / "report.docx", "r") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    assert "Google API Key" in doc_xml
    assert sample_google not in doc_xml
