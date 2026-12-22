"""Tests for default crawl+secrets across all modes and extended passive red-team OSINT checks."""

from __future__ import annotations

import json
import zipfile

from endpointgalaxy import endpoints, engine, js_secrets, passive_redteam, recon
from endpointgalaxy.cli import build_parser, main
from endpointgalaxy.dns_engine import MultiResolver
from endpointgalaxy.models import DnsStatus, SourceFetchResult


class _FakeResp:
    def __init__(self, status_code=200, text="", json_data=None, content=b""):
        self.status_code = status_code
        self.text = text
        self._json = json_data
        self.content = content if content else text.encode("utf-8")

    def json(self):
        return self._json


def test_subdomains_mode_runs_crawling_and_file_secrets_by_default(monkeypatch, capsys, tmp_path, clean_env):
    """Ensure --mode subdomains crawls live hosts and extracts masked secrets & paths by default."""
    sample_gh = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    called = {"crawl": False, "scan": False}

    monkeypatch.setattr(engine, "fetch_crtsh", lambda *a, **kw: ["app.example.com"])
    for fn_name in (
        "fetch_hackertarget", "fetch_certspotter", "fetch_rapiddns", "fetch_bufferover",
        "fetch_threatminer", "fetch_threatcrowd", "fetch_alienvault_subdomains", "fetch_leakix",
        "fetch_anubis_db", "fetch_urlscan_subdomains", "fetch_wayback_subdomains",
        "attempt_zone_transfer", "bruteforce_subdomains", "permutation_scan",
    ):
        monkeypatch.setattr(engine, fn_name, lambda *a, **kw: [])
    monkeypatch.setattr(engine, "resolve_host_to_ips", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "get_asns_from_ips", lambda *a, **kw: set())
    monkeypatch.setattr(
        engine,
        "MultiResolver",
        lambda *a, **kw: MultiResolver(
            resolvers=["1.1.1.1"],
            use_system_first=False,
            query_fn=lambda h, r, n, t: (DnsStatus.RESOLVED, ["203.0.113.10"]) if r == "A" else (DnsStatus.NO_DATA, []),
        ),
    )

    async def fake_gather_domains(hosts, concurrency, timeout):
        return [(h, 200, "tested", "") for h in hosts]

    monkeypatch.setattr(engine, "gather_domains_detailed", fake_gather_domains)

    def fake_crawl(host, **kw):
        called["crawl"] = True
        return SourceFetchResult(
            source="live_crawler",
            ok=True,
            items=[f"https://{host}/config.json", f"https://{host}/static/main.js"],
            metadata={
                "http_statuses": {f"https://{host}/config.json": 200},
                "fetched_js_bodies": {f"https://{host}/static/main.js": (200, "application/javascript", f'window.t="{sample_gh}";')},
                "fetched_text_bodies": {f"https://{host}/config.json": (200, "application/json", '{"log": "/var/log/app/prod.log"}')},
            },
        )

    monkeypatch.setattr(engine, "crawl_live_host", fake_crawl)

    orig_scan = engine.scan_potential_files

    def spy_scan(*a, **kw):
        called["scan"] = True
        return orig_scan(*a, **kw)

    monkeypatch.setattr(engine, "scan_potential_files", spy_scan)

    out_dir = tmp_path / "sub_crawl_secrets"
    rc = main(["example.com", "--mode", "subdomains", "--no-external-tools", "--no-takeover", "--json", "-o", str(out_dir)])
    assert rc == 0
    assert called["crawl"] is True
    assert called["scan"] is True
    # Subdomains-only mode still emits ZERO .txt files
    assert list(out_dir.glob("*.txt")) == []

    cli_out = capsys.readouterr().out
    assert "GitHub Token" in cli_out
    assert "/var/log/app/prod.log" in cli_out
    assert sample_gh not in cli_out

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["js_secrets"] >= 1
    assert report["summary"]["file_paths_extracted"] >= 1
    assert sample_gh not in json.dumps(report)


def test_tls_certificate_audit_flags_expired_untrusted_and_deprecated_tls():
    def fake_cert(host, port, timeout):
        if host == "legacy.example.com":
            return {
                "host": host, "port": 443, "reachable": True, "verified": False,
                "verify_error": "hostname mismatch", "tls_version": "TLSv1.1",
                "cipher": "AES128-SHA", "subject_cn": "*.other.net", "issuer": "SelfCA",
                "not_after": "Jan 01 00:00:00 2020 GMT", "days_until_expiry": -100,
                "sans": ["alt.example.com"],
            }
        return {
            "host": host, "port": 443, "reachable": True, "verified": True,
            "tls_version": "TLSv1.3", "issuer": "Let's Encrypt",
            "not_after": "Jan 01 00:00:00 2030 GMT", "days_until_expiry": 1000,
            "sans": ["www.example.com"],
        }

    res = passive_redteam.inspect_tls_certificates(["legacy.example.com", "ok.example.com"], cert_fetch_fn=fake_cert)
    assert "alt.example.com" in res["san_hostnames"]
    checks = {i["check"] for i in res["issues"]}
    assert "TLS Certificate Trust / Hostname Failure" in checks
    assert "Expired TLS Certificate" in checks
    assert "Deprecated TLS Protocol" in checks


def test_http_security_headers_cors_cookies_waf_and_tech():
    def fake_fetch(url, timeout):
        if url.startswith("https://"):
            return (
                200,
                {
                    "server": "Apache/2.4.41",
                    "x-powered-by": "PHP/7.4.3",
                    "cf-ray": "12345-BOM",
                    "access-control-allow-origin": "*",
                    "access-control-allow-credentials": "true",
                },
                ["PHPSESSID=abc123; Path=/"],
                '<html><head></head><body><script src="/_next/static/chunk.js"></script><img src="/wp-content/uploads/a.png"></body></html>',
            )
        return None, {}, [], ""

    res = passive_redteam.audit_http_security_and_tech(["app.example.com"], fetch_fn=fake_fetch)
    assert "Cloudflare CDN/WAF" in res["wafs"]
    assert "Next.js" in res["technologies"]
    assert "WordPress" in res["technologies"]
    checks = {i["check"] for i in res["issues"]}
    assert "Missing HSTS Header" in checks
    assert "Missing Content-Security-Policy" in checks
    assert "Permissive CORS with Credentials" in checks
    assert "Version Banner Disclosure" in checks
    assert any(c.startswith("Insecure Cookie Flags (PHPSESSID)") for c in checks)


def test_extended_email_auth_and_saas_idp_fingerprinting():
    def fake_dns(host, rtype):
        mapping = {
            ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=2026"],
            ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=ABC"],
            ("_sip._tls.example.com", "SRV"): ["100 1 443 sipdir.online.lync.com"],
        }
        return mapping.get((host, rtype), [])

    def fake_http(method, url, **kw):
        if "mta-sts.example.com" in url:
            return _FakeResp(200, text="version: STSv1\nmode: testing\n")
        if "login.microsoftonline.com" in url:
            return _FakeResp(200, json_data={"issuer": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0", "authorization_endpoint": "https://login.microsoftonline.com/auth"})
        if url.endswith("/.well-known/openid-configuration"):
            return _FakeResp(200, json_data={"issuer": "https://auth.example.com"})
        return _FakeResp(404)

    heavy_spf = "v=spf1 " + " ".join(f"include:s{i}.example.net" for i in range(12)) + " ~all"
    em_ext = passive_redteam.audit_email_auth_extended(
        "example.com",
        dns_txt_recs=[heavy_spf],
        dmarc_recs=["v=DMARC1; p=quarantine; pct=25"],
        query_fn=fake_dns,
        http_fn=fake_http,
    )
    assert em_ext["mta_sts_present"] is True
    assert em_ext["dkim_selectors"][0]["selector"] == "google"
    assert em_ext["spf_lookup_count"] == 12
    e_checks = {i["check"] for i in em_ext["issues"]}
    assert "MTA-STS in Testing Mode" in e_checks
    assert "SPF Lookup Limit Exceeded (>10)" in e_checks
    assert "Partial DMARC Enforcement (pct<100)" in e_checks
    assert "DMARC Missing Aggregate Reporting (rua)" in e_checks

    saas = passive_redteam.fingerprint_saas_and_idp(
        "example.com",
        dns_txt_recs=["google-site-verification=abc", "atlassian-domain-verification=xyz", "slack-domain-verification=123"],
        mx_exchanges=["example-com.mail.protection.outlook.com"],
        query_fn=fake_dns,
        http_fn=fake_http,
    )
    svcs = {s["service"] for s in saas["saas_services"]}
    assert "Google Workspace / Search Console" in svcs
    assert "Atlassian (Jira / Confluence)" in svcs
    assert "Slack" in svcs
    assert "Microsoft 365 / Exchange Online" in svcs
    assert saas["idp"]["azure_tenant_id"] == "11111111-2222-3333-4444-555555555555"
    assert saas["idp"]["oidc_issuer"] == "https://auth.example.com"
    assert len(saas["srv_records"]) == 1


def test_asn_buckets_dev_footprint_well_known_favicon_and_pivots():
    def fake_http(method, url, **kw):
        if "ipinfo.io" in url:
            return _FakeResp(200, json_data={"org": "AS13335 Cloudflare, Inc.", "country": "US"})
        if "api.bgpview.io" in url:
            return _FakeResp(200, json_data={"data": {"prefixes": [{"prefix": "203.0.113.0/24", "asn": {"asn": 13335, "name": "CLOUDFLARENET", "country_code": "US"}}]}})
        if "registry.npmjs.org" in url:
            return _FakeResp(200, json_data={"objects": [{"package": {"name": "@acme/sdk", "version": "1.2.3", "links": {"npm": "https://www.npmjs.com/package/@acme/sdk"}}}]})
        if "pypi.org" in url:
            return _FakeResp(200, json_data={"info": {"name": "acme", "version": "2.0.0", "package_url": "https://pypi.org/project/acme/"}})
        if "hub.docker.com" in url:
            return _FakeResp(200, json_data={"results": [{"namespace": "acme", "name": "api", "pull_count": 1200}]})
        if "gitlab.com" in url:
            return _FakeResp(200, json_data=[{"path_with_namespace": "acme/docs", "web_url": "https://gitlab.com/acme/docs", "description": "public docs"}])
        if "swaggerhub.com" in url:
            return _FakeResp(200, json_data={"apis": [{"name": "acme-api", "description": "REST API", "properties": [{"type": "Swagger", "url": "https://api.swaggerhub.com/apis/acme/acme-api"}]}]})
        if url.endswith("/.well-known/security.txt"):
            return _FakeResp(200, text="Contact: mailto:sec@acme.com\nExpires: 2020-01-01T00:00:00Z\n")
        if url.endswith("/.well-known/assetlinks.json"):
            return _FakeResp(200, text='[{"target": {"package_name": "com.acme.mobile"}}]')
        if url.endswith("/.well-known/apple-app-site-association"):
            return _FakeResp(200, text='{"applinks": {"details": [{"appID": "TEAM.com.acme.ios"}]}}')
        if url.endswith("/robots.txt"):
            return _FakeResp(200, text="User-agent: *\nDisallow: /admin/internal\n")
        if url.endswith("/crossdomain.xml"):
            return _FakeResp(200, text='<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>')
        if url.endswith("/favicon.ico"):
            return _FakeResp(200, content=b"FAKE-FAVICON-BYTES")
        return _FakeResp(404)

    asn = passive_redteam.summarize_asn_and_netblocks({"acme.com": ["127.0.0.1", "203.0.113.10"]}, http_fn=fake_http)
    assert len(asn) == 1 and asn[0]["asn"] == "AS13335" and asn[0]["prefix"] == "203.0.113.0/24"

    refs = passive_redteam.find_cloud_and_saas_references(
        ["https://acme-assets.s3.amazonaws.com/logo.js"],
        {"https://acme.com/": (200, "text/html", "https://acme.blob.core.windows.net/pub https://trello.com/b/AbCd1234 https://acme.atlassian.net/wiki")},
    )
    assert any(b["provider"] == "AWS S3" for b in refs["cloud_buckets"])
    assert any(b["provider"] == "Azure Blob" for b in refs["cloud_buckets"])
    assert any(w["service"] == "Trello" for w in refs["external_workspace_links"])

    dev = passive_redteam.check_external_dev_footprint("acme.com", company="Acme", http_fn=fake_http)
    assert {d["platform"] for d in dev} == {"npm", "PyPI", "Docker Hub", "GitLab", "SwaggerHub"}

    wk = passive_redteam.check_well_known_and_favicon("acme.com", http_fn=fake_http)
    assert "Android: com.acme.mobile" in wk["mobile_apps"]
    assert "iOS: TEAM.com.acme.ios" in wk["mobile_apps"]
    assert "/admin/internal" in wk["sensitive_robots_paths"]
    assert wk["shodan_favicon_query"].startswith("http.favicon.hash:")
    wk_checks = {i["check"] for i in wk["issues"]}
    assert "Expired security.txt" in wk_checks
    assert "Wildcard Cross-Domain Policy (/crossdomain.xml)" in wk_checks

    piv = passive_redteam.collect_public_osint_pivots(
        "acme.com",
        company="Acme",
        crawled_bodies={"https://acme.com/": (200, "text/html", '<a href="https://linkedin.com/company/acme">LI</a> <a href="https://hackerone.com/acme">H1</a>')},
        subdomain_names=["staging-admin.acme.com", "blog.acme.com"],
        favicon_hash=wk["favicon_mmh3"],
    )
    assert {s["platform"] for s in piv["social_profiles"]} == {"LinkedIn", "HackerOne"}
    assert any(h["subdomain"] == "staging-admin.acme.com" for h in piv["high_value_subdomains"])
    assert any(d["engine"] == "Shodan (Favicon)" for d in piv["osint_dorks"])


def test_extended_passive_renders_once_across_html_docx_pdf_and_cli_flag(capsys, tmp_path):
    parser = build_parser()
    assert parser.parse_args(["example.com", "--no-extended-passive"]).no_extended_passive is True

    from endpointgalaxy.reporting import build_docx_bytes, build_pdf_bytes, print_segmented_cli_report, render_html_report

    payload = {
        "tool": "EndpointGalaxy",
        "version": "4.7.0",
        "target": "example.com",
        "company": "Acme Corp",
        "mode": "both",
        "generated_at": "2026-12-22T00:00:00Z",
        "summary": {"valid_resolved": 1, "in_scope_endpoints": 0},
        "subdomains": {"valid_resolved": [], "valid_unresolved": [], "potential_wildcard": [], "rejected": []},
        "endpoints": {"in_scope": [], "detailed": [], "js_secrets": [], "file_paths": []},
        "recon": {
            "enabled": True,
            "whois": {},
            "dns_mx_audit": {},
            "extended_passive": {
                "tls_audit": {"certificates": [{"host": "example.com", "tls_version": "TLSv1.3", "verified": True, "issuer": "LE", "not_after": "2030", "days_until_expiry": 999, "sans": ["www.example.com"]}], "issues": []},
                "http_security": {"hosts": [{"host": "example.com", "http_status": 200, "wafs": ["Cloudflare CDN/WAF"], "technologies": ["Next.js"], "missing_headers": ["content-security-policy"]}], "issues": []},
                "email_auth_extended": {"mta_sts_present": False, "tls_rpt_present": False, "bimi_present": False, "dkim_selectors": [], "spf_lookup_count": 4, "issues": []},
                "saas_idp": {"saas_services": [{"service": "Slack", "evidence": "TXT"}], "srv_records": [], "idp": {"azure_tenant_id": "11111111-2222-3333-4444-555555555555"}},
                "asn_netblocks": [{"ip": "203.0.113.10", "asn": "AS13335", "org": "Cloudflare", "prefix": "203.0.113.0/24", "country": "US", "hosts": ["example.com"]}],
                "cloud_references": {"cloud_buckets": [{"provider": "AWS S3", "reference": "acme.s3.amazonaws.com", "source": "https://example.com/"}], "external_workspace_links": []},
                "external_dev_footprint": [{"platform": "npm", "name": "@acme/sdk", "url": "https://npmjs.com/package/@acme/sdk", "detail": "1.0"}],
                "well_known": {"files": [], "mobile_apps": ["Android: com.acme.app"], "sensitive_robots_paths": [], "shodan_favicon_query": "http.favicon.hash:12345", "issues": []},
                "osint_pivots": {"social_profiles": [], "high_value_subdomains": [], "osint_dorks": [{"engine": "Shodan (Favicon)", "query": "http.favicon.hash:12345"}]},
            },
        },
    }

    print_segmented_cli_report(payload)
    cli_out = capsys.readouterr().out
    assert "EXTENDED PASSIVE RED-TEAM ANALYSIS" in cli_out
    assert "acme.s3.amazonaws.com" in cli_out

    html_txt = render_html_report(payload)
    assert "9. Extended Passive Red-Team Attack-Surface Analysis" in html_txt
    assert "11111111-2222-3333-4444-555555555555" in html_txt

    docx_path = tmp_path / "r.docx"
    docx_path.write_bytes(build_docx_bytes(payload))
    with zipfile.ZipFile(docx_path, "r") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    # Regression guard: duplicate Segment 7 & 8 bug stays eliminated
    assert doc_xml.count("7. Extended Passive OSINT &amp; Attribution Recon") == 1
    assert doc_xml.count("9. Extended Passive Red-Team Attack-Surface Analysis") == 1

    pdf_bytes = build_pdf_bytes(payload)
    assert pdf_bytes.startswith(b"%PDF-1.4") and b"%%EOF" in pdf_bytes
