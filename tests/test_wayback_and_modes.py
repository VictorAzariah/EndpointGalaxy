"""Tests for Wayback Machine (domain + company modes), aggregation, and 403/error resilience."""

from __future__ import annotations

import http.server
import json
import ssl
import threading

import httpx

from endpointgalaxy import cli_tools, company_discovery, endpoints, engine
from endpointgalaxy.cli import main
from endpointgalaxy.dns_engine import MultiResolver
from endpointgalaxy.models import DnsStatus, SourceFetchResult


class _FakeResp:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data

    def json(self):
        return self._json


def test_wayback_cdx_pagination_metadata_and_error_reporting(monkeypatch):
    calls = []

    def fake_http(method, url, **kw):
        params = kw.get("params") or {}
        calls.append(params)
        if not params.get("resumeKey"):
            return _FakeResp(
                200,
                json_data=[
                    ["original", "timestamp", "statuscode", "mimetype"],
                    ["https://example.com/static/app.js", "20240101120000", "200", "application/javascript"],
                    [],
                    ["PAGE2_KEY"],
                ],
            )
        return _FakeResp(
            200,
            json_data=[
                ["original", "timestamp", "statuscode", "mimetype"],
                ["https://api.example.com/v1/export?id=1", "20240201083000", "200", "application/json"],
            ],
        )

    monkeypatch.setattr(endpoints, "http_request_with_retry", fake_http)
    res = endpoints.fetch_wayback_cdx_detailed("example.com", max_pages=3)
    assert res.ok is True
    assert res.items == [
        "https://example.com/static/app.js",
        "https://api.example.com/v1/export?id=1",
    ]
    assert res.metadata["first_seen"]["https://example.com/static/app.js"] == "2024-01-01T12:00:00Z"
    assert len(calls) == 2

    # Unsuccessful archive request must NOT look successful
    monkeypatch.setattr(endpoints, "http_request_with_retry", lambda *a, **kw: _FakeResp(503))
    fail = endpoints.fetch_wayback_cdx_detailed("example.com")
    assert fail.ok is False
    assert fail.status_code == 503


def test_wayback_and_aggregation_in_company_endpoints_mode(monkeypatch, capsys, tmp_path, clean_env):
    out_dir = tmp_path / "company_scan"

    monkeypatch.setattr(engine, "fetch_crtsh_org", lambda *a, **kw: ["acme-subsidiary.com", "unrelated-noise.org"])
    monkeypatch.setattr(engine, "fetch_reversewhois_viewdns", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "fetch_theharvester", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "fetch_shodan_org", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "fetch_censys_org", lambda *a, **kw: [])

    def mock_query(hostname, rdtype, ns, timeout):
        if rdtype != "A":
            return DnsStatus.NO_DATA, []
        if hostname in ("acme.com", "acme-subsidiary.com"):
            return DnsStatus.RESOLVED, ["203.0.113.10"]
        return DnsStatus.NXDOMAIN, []

    monkeypatch.setattr(
        engine,
        "MultiResolver",
        lambda *a, **kw: MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query),
    )

    def fake_wb(domain, **kw):
        if domain == "acme.com":
            return SourceFetchResult("wayback_cdx", True, items=["https://acme.com/api/v1/app.js", "https://evil-thirdparty.org/bad"], status_code=200)
        if domain == "acme-subsidiary.com":
            return SourceFetchResult("wayback_cdx", True, items=["https://acme-subsidiary.com/portal/login"], status_code=200)
        return SourceFetchResult("wayback_cdx", True, items=[], status_code=200)

    monkeypatch.setattr(endpoints, "fetch_wayback_cdx_detailed", fake_wb)
    monkeypatch.setattr(endpoints, "fetch_commoncrawl_detailed", lambda *a, **kw: SourceFetchResult("CommonCrawl", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_otx_full", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_urlscan", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_robots_and_sitemaps", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "run_comprehensive_recon", lambda *a, **kw: {"enabled": True, "whois": {}, "dns_mx_audit": {}, "reverse_ip": [], "shodan_censys_services": [], "emails": [], "email_source_stats": {}, "github_recon": {}, "senior_management": [], "port_scan": {"status": "skipped", "detail": "mocked", "scans": []}})

    rc = main([
        "acme.com",
        "--mode", "endpoints",
        "--company", "Acme Corp",
        "--no-external-tools",
        "--no-http-probe",
        "--no-takeover",
        "--json",
        "-o", str(out_dir),
    ])
    assert rc == 0
    cli_out = capsys.readouterr().out

    # Only all_endpoints.txt is written as a .txt file; no other .txt/.tsv files
    assert [p.name for p in sorted(out_dir.glob("*.txt"))] == ["all_endpoints.txt"]
    assert list(out_dir.glob("*.tsv")) == []
    assert (out_dir / "report.html").is_file()
    assert (out_dir / "report.docx").is_file()
    assert (out_dir / "report.pdf").is_file()

    in_scope = (out_dir / "all_endpoints.txt").read_text(encoding="utf-8").splitlines()
    assert in_scope == ["https://acme.com/api/v1/app.js"]

    # Company endpoints, excluded endpoints, and company domain appear in CLI and HTML report
    assert "https://acme-subsidiary.com/portal/login" in cli_out
    assert "https://evil-thirdparty.org/bad" in cli_out
    html_txt = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "https://acme-subsidiary.com/portal/login" in html_txt
    assert "https://evil-thirdparty.org/bad" in html_txt

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    stats = report["summary"]["endpoint_stats"]
    assert stats["javascript_files"] == 1
    assert stats["historical_urls"] >= 2
    assert stats["out_of_scope_excluded"] == 1
    assert report["endpoints"]["company_candidates"] == ["https://acme-subsidiary.com/portal/login"]
    assert report["endpoints"]["excluded"] == ["https://evil-thirdparty.org/bad"]


def test_http_403_and_error_responses_preserve_archive_endpoints(monkeypatch, tmp_path):
    """Localhost server returning 403/404/500/503 still preserves passive & Wayback endpoints."""

    class StatusHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_HEAD(self):
            code = int(self.path.strip("/").split("-")[0]) if self.path.strip("/").split("-")[0].isdigit() else 403
            self.send_response(code)
            self.end_headers()

        def do_GET(self):
            code = int(self.path.strip("/").split("-")[0]) if self.path.strip("/").split("-")[0].isdigit() else 403
            self.send_response(code)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StatusHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import asyncio
        urls = [
            f"http://127.0.0.1:{port}/{c}-ep"
            for c in (200, 301, 403, 404, 429, 500, 502, 503)
        ]
        # Prevent redirect loops on 301 without Location header
        results = asyncio.run(endpoints.gather_alive_detailed(urls, concurrency=4, timeout=3.0))
        by_url = {u: (c, ps) for u, c, ps, _ in results}
        assert by_url[f"http://127.0.0.1:{port}/200-ep"][0] == 200
        assert by_url[f"http://127.0.0.1:{port}/403-ep"] == (403, "tested")
        assert by_url[f"http://127.0.0.1:{port}/404-ep"] == (404, "tested")
        assert by_url[f"http://127.0.0.1:{port}/429-ep"] == (429, "tested")
        assert by_url[f"http://127.0.0.1:{port}/500-ep"] == (500, "tested")
        assert by_url[f"http://127.0.0.1:{port}/502-ep"] == (502, "tested")
        assert by_url[f"http://127.0.0.1:{port}/503-ep"] == (503, "tested")
    finally:
        server.shutdown()
        server.server_close()

    # Verify collect_for_subdomain continues collecting from Wayback/Gau/CC/Waybackurls on 403 and TLS/timeout hosts
    monkeypatch.setattr(endpoints, "fetch_wayback_cdx_detailed", lambda *a, **kw: SourceFetchResult("wayback_cdx", True, items=["https://restricted.example.com/backup/database_backup.sql"]))
    monkeypatch.setattr(endpoints, "fetch_commoncrawl_detailed", lambda *a, **kw: SourceFetchResult("CommonCrawl", True, items=["https://restricted.example.com/v1/old.js"]))
    monkeypatch.setattr(endpoints, "fetch_waybackurls_detailed", lambda *a, **kw: SourceFetchResult("waybackurls", True, items=["https://restricted.example.com/legacy"]))
    monkeypatch.setattr(endpoints, "fetch_gau_detailed", lambda *a, **kw: SourceFetchResult("gau", True, items=["https://restricted.example.com/docs/api"]))
    monkeypatch.setattr(endpoints, "fetch_otx_full", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_urlscan", lambda *a, **kw: [])

    class Args:
        timeout = 5.0
        retries = 0
        no_external_tools = False
        no_wayback = False
        no_commoncrawl = False
        no_robots = False
        otx_limit = 50
        urlscan_limit = 50
        cc_index = ""

    # Test with 403 host AND with TLS error host AND timeout host
    for code, pstatus in ((403, "tested"), (None, "tls_error"), (None, "timeout")):
        agg = endpoints.EndpointAggregator("example.com")
        collected, _, _ = endpoints.collect_for_subdomain(
            "restricted.example.com",
            Args(),
            None,
            None,
            scope_root="example.com",
            is_live_dns=True,
            host_http_status=code,
            host_probe_status=pstatus,
            aggregator=agg,
        )
        assert "https://restricted.example.com/backup/database_backup.sql" in collected
        assert "https://restricted.example.com/v1/old.js" in collected
        assert "https://restricted.example.com/legacy" in collected
        assert "https://restricted.example.com/docs/api" in collected
        assert agg.records["https://restricted.example.com/backup/database_backup.sql"].probe_status == "not_tested"

    # Verify transport error classification
    assert endpoints._classify_transport_error(httpx.ReadTimeout("timed out")) == "timeout"
    assert endpoints._classify_transport_error(ssl.SSLError("TLS handshake failed")) == "tls_error"
