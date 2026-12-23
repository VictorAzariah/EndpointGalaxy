"""Tests for WHOIS/DNS-MX audit, Reverse IP, Shodan/Censys, Email scraping, GitHub Recon, Management info, and Nmap."""

from __future__ import annotations

import json
import zipfile

from endpointgalaxy import doctor, engine, endpoints, recon, tool_health
from endpointgalaxy.cli import main
from endpointgalaxy.dns_engine import MultiResolver
from endpointgalaxy.models import DnsStatus, SourceFetchResult
from endpointgalaxy.utils import SubprocessOutcome


class _FakeResp:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data

    def json(self):
        return self._json


def test_whois_lookup_highlights_vulnerabilities_and_healthy_domains():
    # Vulnerable domain: expiring soon, missing transfer lock, unsigned DNSSEC, exposed contact email, dangling NS
    def fake_rdap_vuln(method, url, **kw):
        return _FakeResp(
            200,
            json_data={
                "status": ["active"],  # lacks clientTransferProhibited!
                "secureDNS": {"delegationSigned": False},
                "events": [
                    {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2026-12-30T00:00:00Z"},  # within 10 days!
                ],
                "nameservers": [{"ldhName": "ns1.dangling-provider.example"}],
                "entities": [
                    {
                        "roles": ["registrant"],
                        "vcardArray": ["vcard", [["fn", {}, "text", "Acme Corp"], ["email", {}, "text", "admin@acme.test"]]],
                    },
                    {
                        "roles": ["registrar"],
                        "vcardArray": ["vcard", [["fn", {}, "text", "TestRegistrar Inc."]]],
                    },
                ],
            },
        )

    def mock_ns_dns(hostname, rdtype, ns, timeout):
        return DnsStatus.NXDOMAIN, []

    res_obj = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_ns_dns)
    audit = recon.lookup_whois_and_audit(
        "acme.test",
        resolver=res_obj,
        http_fn=fake_rdap_vuln,
        whois_port43_fn=lambda d, t: "",
    )
    assert audit["source"] == "rdap"
    assert audit["registrar"] == "Acme Corp" or audit["registrar"] == "TestRegistrar Inc."
    checks = {v["check"]: v["severity"] for v in audit["vulnerabilities"]}
    assert checks.get("Imminent Domain Expiration") == "high"
    assert checks.get("Missing Registrar Transfer Lock") == "high"
    assert checks.get("DNSSEC Disabled / Unsigned") == "medium"
    assert checks.get("Unredacted WHOIS Contact Email(s)") == "low"
    assert checks.get("Unresolvable / Dangling Nameserver") == "high"

    # Fallback Port-43 WHOIS check on healthy domain
    healthy_txt = "\n".join([
        "Registrar: SafeReg LLC",
        "Creation Date: 2015-05-01T00:00:00Z",
        "Registry Expiry Date: 2032-05-01T00:00:00Z",
        "Domain Status: clientTransferProhibited",
        "Name Server: ns1.example.com",
        "DNSSEC: signedDelegation",
    ])
    healthy = recon.lookup_whois_and_audit(
        "healthy.test",
        http_fn=lambda *a, **kw: _FakeResp(404),
        whois_port43_fn=lambda d, t: healthy_txt,
    )
    assert healthy["source"] == "whois_port43"
    assert healthy["registrar"] == "SafeReg LLC"
    assert healthy["vulnerabilities"] == []


def test_dns_and_mx_audit_detects_spf_dmarc_caa_and_dangling_mx():
    def fake_dns(host, rtype):
        mapping = {
            ("example.com", "A"): ["203.0.113.10"],
            ("example.com", "NS"): ["ns1.example.com"],
            ("example.com", "MX"): ["10 dead-mx.thirdparty.test"],
            ("dead-mx.thirdparty.test", "A"): [],  # dangling MX!
            ("example.com", "TXT"): ["v=spf1 +all"],  # permissive SPF!
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:sec@example.com"],
            ("example.com", "CAA"): [],
        }
        return mapping.get((host, rtype), [])

    audit = recon.audit_dns_and_mx("example.com", query_fn=fake_dns)
    checks = {v["check"] for v in audit["vulnerabilities"]}
    assert "Dangling / Unresolvable MX Record" in checks
    assert "Permissive SPF (+all)" in checks
    assert "Weak DMARC Policy (p=none)" in checks
    assert "Missing CAA Record" in checks


def test_reverse_ip_and_shodan_censys_skips_private_and_enriches_public():
    def fake_http(method, url, **kw):
        if "hackertarget.com" in url:
            return _FakeResp(200, text="app.example.com\ncohosted-other.org\n")
        if "internetdb.shodan.io" in url:
            return _FakeResp(200, json_data={"ports": [80, 443, 8443], "vulns": ["CVE-2024-9999"], "hostnames": ["edge.example.com"], "cpes": ["cpe:/a:nginx:nginx"]})
        if "api.shodan.io/shodan/host" in url:
            return _FakeResp(200, json_data={"ports": [80, 443], "vulns": ["CVE-2024-9999"], "org": "Example Cloud", "isp": "Example ISP", "hostnames": ["api.example.com"]})
        if "search.censys.io/api/v2/hosts" in url:
            return _FakeResp(200, json_data={"result": {"services": [{"port": 443, "service_name": "HTTPS"}]}})
        return _FakeResp(404)

    res = recon.reverse_ip_and_shodan_censys_enum(
        "example.com",
        {"app.example.com": ["127.0.0.1", "10.0.0.5", "203.0.113.42"]},
        {"shodan": "SHODAN_KEY", "censys_id": "CID", "censys_secret": "CSEC"},
        http_fn=fake_http,
        ptr_fn=lambda ip: "edge.example.com",
    )
    assert len(res["reverse_ip"]) == 1
    row = res["reverse_ip"][0]
    assert row["ip"] == "203.0.113.42"
    assert row["open_ports_passive"] == [80, 443, 8443]
    assert "cohosted-other.org" in row["external_cohosted"]
    assert "edge.example.com" in row["in_scope_domains"]
    providers = {s["provider"] for s in res["shodan_censys_services"]}
    assert {"Shodan InternetDB", "Shodan API", "Censys API"} <= providers


def test_harvest_surface_emails_multi_source_attribution_and_noise_filtering():
    def fake_http(method, url, **kw):
        if "keyserver.ubuntu.com" in url:
            return _FakeResp(200, text="uid:Alice <alice@example.com>:\n")
        if "api.hunter.io" in url:
            return _FakeResp(200, json_data={"data": {"emails": [{"value": "ciso@example.com", "first_name": "Sam", "last_name": "Lee", "position": "CISO", "sources": [{"uri": "https://example.com/security"}]}]}})
        return _FakeResp(404)

    res = recon.harvest_surface_emails(
        "example.com",
        whois_emails=["ops@example.com"],
        crawled_bodies={
            "https://example.com/contact": (200, "text/html", "Reach press@example.com or ignore icon@2x.png and test@example.org"),
        },
        github_emails={"https://github.com/acme/repo": ["dev@example.com", "dev@noreply.github.com"]},
        hunter_key="HUNTER_KEY",
        allow_external_tools=False,
        http_fn=fake_http,
    )
    by_email = {e["email"]: e for e in res["emails"]}
    assert "ops@example.com" in by_email and "whois:example.com" in by_email["ops@example.com"]["sources"]
    assert "press@example.com" in by_email and "web_page:https://example.com/contact" in by_email["press@example.com"]["sources"]
    assert "dev@example.com" in by_email and "github:https://github.com/acme/repo" in by_email["dev@example.com"]["sources"]
    assert "alice@example.com" in by_email and any("keyserver.ubuntu.com" in s for s in by_email["alice@example.com"]["sources"])
    assert "ciso@example.com" in by_email and "hunter.io (https://example.com/security)" in by_email["ciso@example.com"]["sources"]
    assert "icon@2x.png" not in by_email


def test_github_recon_discovers_repos_and_runs_trufflehog_gitleaks_and_api_scanner():
    raw_secret_th = "ghp_" + "A9B8C7D6E5F4G3H2I1J0K9L8M7N6O5P4Q3R2"
    raw_secret_api = "AIza" + "SyQ1W2E3R4T5Y6U7I8O9P0A1S2D3F4G5H6J"

    def fake_http(method, url, **kw):
        if "search/users" in url:
            return _FakeResp(200, json_data={"items": [{"login": "acme-security", "html_url": "https://github.com/acme-security"}]})
        if "/orgs/acme-security/repos" in url:
            return _FakeResp(200, json_data=[{"full_name": "acme-security/portal", "html_url": "https://github.com/acme-security/portal", "language": "Python", "stargazers_count": 42, "default_branch": "main"}])
        if "search/repositories" in url:
            return _FakeResp(200, json_data={"items": []})
        if "/commits" in url:
            return _FakeResp(200, json_data=[{"commit": {"author": {"email": "sec@example.com"}}}])
        if "/contents" in url:
            return _FakeResp(200, json_data=[{"name": ".env", "download_url": "https://raw.githubusercontent.com/acme-security/portal/main/.env"}])
        if "raw.githubusercontent.com" in url:
            return _FakeResp(200, text=f'GOOGLE_KEY="{raw_secret_api}"\n')
        return _FakeResp(404)

    def fake_find(names):
        if "trufflehog" in names:
            return "/usr/bin/trufflehog"
        if "gitleaks" in names:
            return "/usr/bin/gitleaks"
        if "git" in names:
            return "/usr/bin/git"
        if "gitdorker" in names:
            return "/usr/bin/gitdorker"
        return None

    def fake_sub(cmd, **kw):
        if "trufflehog" in cmd[0]:
            payload = json.dumps({
                "DetectorName": "GitHub",
                "Raw": raw_secret_th,
                "Verified": True,
                "SourceMetadata": {"Data": {"Git": {"file": "deploy/ci.yml"}}},
            })
            return SubprocessOutcome(0, payload + "\n", "")
        if "git" == cmd[0].rsplit("/", 1)[-1] and "clone" in cmd:
            import os
            os.makedirs(cmd[-1], exist_ok=True)
            return SubprocessOutcome(0, "", "")
        if "gitleaks" in cmd[0]:
            rep_idx = cmd.index("--report-path") + 1
            with open(cmd[rep_idx], "w", encoding="utf-8") as fh:
                json.dump([{"RuleID": "stripe-live", "Secret": "sk_live_" + "GitleaksTest99887766554433", "File": "pay.py"}], fh)
            return SubprocessOutcome(0, "", "")
        return SubprocessOutcome(0, "", "")

    res = recon.github_recon_scan(
        "example.com",
        "Acme Corp",
        github_token="ghp_" + "test_token_placeholder_0001",
        http_fn=fake_http,
        subproc_fn=fake_sub,
        find_exe_fn=fake_find,
    )
    assert any(r["full_name"] == "acme-security/portal" for r in res["repositories"])
    assert {"trufflehog", "gitleaks", "gitdorker", "github-api", "github-api-scanner"} & set(res["tools_used"])
    assert "trufflehog" in res["tools_used"] and "gitleaks" in res["tools_used"] and "gitdorker" in res["tools_used"]
    tools_found = {f["tool"] for f in res["secret_findings"]}
    assert "trufflehog" in tools_found
    assert "gitleaks" in tools_found
    assert "github-api-scanner" in tools_found
    serialized = json.dumps(res["secret_findings"])
    assert raw_secret_th not in serialized
    assert raw_secret_api not in serialized
    assert ("sk_live_" + "GitleaksTest99887766554433") not in serialized
    assert res["commit_emails"].get("https://github.com/acme-security/portal") == ["sec@example.com"]


def test_scrape_senior_management_extracts_html_jsonld_wiki_and_github():
    html_page = """
    <html><head><script type="application/ld+json">
      {"@type": "Person", "name": "Elena Vance", "jobTitle": "Chief Information Security Officer"}
    </script></head><body>
      <div class="card"><h3>Marcus Holloway</h3><span>Chief Executive Officer</span></div>
      <div class="card"><span class="role">Vice President</span><h4>Clara Oswald</h4></div>
    </body></html>
    """

    def fake_http(method, url, **kw):
        if "en.wikipedia.org" in url:
            return _FakeResp(200, json_data={"query": {"search": [{"title": "Acme Corp", "snippet": "CEO Arthur Pendelton leads Acme Corp"}]}})
        if "public_members" in url:
            return _FakeResp(200, json_data=[{"login": "cto-user"}])
        if "/users/cto-user" in url:
            return _FakeResp(200, json_data={"name": "Victor Chen", "bio": "CTO at Acme Corp", "html_url": "https://github.com/cto-user"})
        return _FakeResp(404)

    people = recon.scrape_senior_management(
        "example.com",
        "Acme Corp",
        crawled_bodies={"https://example.com/leadership": (200, "text/html", html_page)},
        github_orgs=[{"login": "acme-security"}],
        http_fn=fake_http,
    )
    names = {p["name"]: p for p in people}
    assert "Elena Vance" in names
    assert "Marcus Holloway" in names
    assert "Clara Oswald" in names
    assert "Arthur Pendelton" in names
    assert "Victor Chen" in names


def test_nmap_port_scan_uses_exact_flags_and_handles_priv_fallback_or_missing():
    invoked = []
    sample_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <address addr="203.0.113.10" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open" reason="syn-ack"/>
            <service name="https" product="nginx" version="1.25.0"/>
            <script id="http-title" output="Acme Portal"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""

    def fake_run(cmd, **kw):
        invoked.append(cmd)
        # First call (-sS): verify exact required flags
        if "-sS" in cmd:
            assert ["-p-", "-sS", "-Pn", "-n", "--min-rate", "140", "203.0.113.10", "--open", "-sVC"] == cmd[1:10]
            return SubprocessOutcome(1, "", "You requested a scan type which requires root privileges.")
        # Automatic fallback to -sT after privilege denial
        xml_idx = cmd.index("-oX") + 1
        with open(cmd[xml_idx], "w", encoding="utf-8") as fh:
            fh.write(sample_xml)
        return SubprocessOutcome(0, "", "")

    res = recon.run_nmap_port_scans(
        {"app.example.com": ["203.0.113.10"], "api.example.com": ["203.0.113.10"]},
        find_exe_fn=lambda names: "/usr/bin/nmap",
        subproc_fn=fake_run,
    )
    assert res["status"] == "completed"
    # Deduplicated single IP scanned once (-sS attempted then -sT fallback)
    assert len(res["scans"]) == 1
    assert res["scans"][0]["open_ports"][0]["port"] == 443
    assert res["scans"][0]["open_ports"][0]["service"] == "https"
    assert "nginx 1.25.0" in res["scans"][0]["open_ports"][0]["version"]

    # Missing nmap reports gracefully
    miss = recon.run_nmap_port_scans({"app.example.com": ["203.0.113.10"]}, find_exe_fn=lambda names: None)
    assert miss["status"] == "missing"


def test_mode_both_runs_recon_and_active_bruteforce_by_default_into_all_reports(monkeypatch, capsys, tmp_path, clean_env):
    out_dir = tmp_path / "both_recon_out"
    called = {"bruteforce_len": 0, "recon": False}

    monkeypatch.setattr(engine, "fetch_crtsh", lambda *a, **kw: ["app.example.com"])
    for fn_name in (
        "fetch_hackertarget", "fetch_certspotter", "fetch_rapiddns", "fetch_bufferover",
        "fetch_threatminer", "fetch_threatcrowd", "fetch_alienvault_subdomains", "fetch_leakix",
        "fetch_anubis_db", "fetch_urlscan_subdomains", "fetch_wayback_subdomains",
        "attempt_zone_transfer", "permutation_scan",
    ):
        monkeypatch.setattr(engine, fn_name, lambda *a, **kw: [])
    monkeypatch.setattr(engine, "resolve_host_to_ips", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "get_asns_from_ips", lambda *a, **kw: set())

    def fake_bf(domain, wordlist, **kw):
        called["bruteforce_len"] = len(wordlist)
        return ["vpn.example.com"]

    monkeypatch.setattr(engine, "bruteforce_subdomains", fake_bf)
    monkeypatch.setattr(
        engine,
        "MultiResolver",
        lambda *a, **kw: MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, n, t: (DnsStatus.RESOLVED, ["203.0.113.20"]) if r == "A" else (DnsStatus.NO_DATA, [])),
    )
    monkeypatch.setattr(endpoints, "fetch_wayback_cdx_detailed", lambda *a, **kw: SourceFetchResult("wayback_cdx", True, items=["https://example.com/static/app.js"]))
    monkeypatch.setattr(endpoints, "fetch_commoncrawl_detailed", lambda *a, **kw: SourceFetchResult("CommonCrawl", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_otx_full", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_urlscan", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_robots_and_sitemaps", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "gather_domains_detailed", lambda *a, **kw: [])

    def fake_recon(*a, **kw):
        called["recon"] = True
        return {
            "enabled": True,
            "whois": {"domain": "example.com", "source": "rdap", "registrar": "TestReg", "expiration_date": "2027-01-01", "days_until_expiry": 14, "statuses": ["active"], "name_servers": ["ns1.example.com"], "dnssec": "unsigned", "emails": ["admin@example.com"], "vulnerabilities": [{"severity": "high", "check": "Imminent Domain Expiration", "detail": "Expires in 14d"}]},
            "dns_mx_audit": {"domain": "example.com", "records": {"A": ["203.0.113.20"], "MX": ["10 mail.example.com"]}, "mx_details": [{"preference": "10", "exchange": "mail.example.com", "ips": ["203.0.113.20"]}], "vulnerabilities": [{"severity": "medium", "check": "Missing DMARC Record", "detail": "No DMARC"}]},
            "reverse_ip": [{"ip": "203.0.113.20", "ptr": "app.example.com", "known_hosts": ["example.com"], "in_scope_domains": ["example.com"], "external_cohosted": ["other.net"], "external_count": 1, "open_ports_passive": [443], "cves": ["CVE-2024-0001"], "sources": ["ptr"]}],
            "shodan_censys_services": [{"provider": "Shodan InternetDB", "ip": "203.0.113.20", "hosts": ["example.com"], "ports": [443], "cves": ["CVE-2024-0001"], "banner_info": "tags=cloud"}],
            "emails": [{"email": "sec@example.com", "sources": ["web_page:https://example.com/security"], "context": "security page"}],
            "email_source_stats": {"web_pages": 1},
            "github_recon": {"organizations": [{"login": "acme"}], "repositories": [{"full_name": "acme/web", "language": "Python", "stars": 5, "discovery_source": "github_org:acme", "html_url": "https://github.com/acme/web"}], "secret_findings": [], "commit_emails": {}, "tools_used": ["github-api"], "errors": []},
            "senior_management": [{"name": "Jane Doe", "title": "CEO", "organization": "Acme", "source_url": "https://example.com/leadership"}],
            "port_scan": {"status": "completed", "detail": "scanned 1 IP", "scans": [{"ip": "203.0.113.20", "hosts": ["example.com"], "scan_type": "-sS", "command": "nmap -p- -sS -Pn -n --min-rate 140 203.0.113.20 --open -sVC", "open_ports": [{"ip": "203.0.113.20", "port": 443, "protocol": "tcp", "state": "open", "service": "https", "version": "nginx 1.25", "scripts": ""}], "error": ""}]},
        }

    monkeypatch.setattr(engine, "run_comprehensive_recon", fake_recon)

    rc = main(["example.com", "--mode", "both", "--no-external-tools", "--no-takeover", "--json", "-o", str(out_dir)])
    assert rc == 0
    assert called["bruteforce_len"] >= 600
    assert called["recon"] is True
    cli_out = capsys.readouterr().out

    # Strict output contract: ONLY all_endpoints.txt in .txt format; rich findings everywhere else
    assert [p.name for p in sorted(out_dir.glob("*.txt"))] == ["all_endpoints.txt"]
    assert (out_dir / "report.html").is_file()
    assert (out_dir / "report.docx").is_file()
    assert (out_dir / "report.pdf").is_file()

    assert "PASSIVE OSINT & ACTIVE RECON SUITE" in cli_out
    assert "sec@example.com" in cli_out
    assert "Jane Doe" in cli_out
    assert "Imminent Domain Expiration" in cli_out
    assert "443/tcp" in cli_out

    html_txt = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "7. Extended Passive OSINT &amp; Attribution Recon" in html_txt
    assert "sec@example.com" in html_txt
    assert "Jane Doe" in html_txt
    assert "acme/web" in html_txt

    with zipfile.ZipFile(out_dir / "report.docx", "r") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    assert "sec@example.com" in doc_xml
    assert "Jane Doe" in doc_xml

    # Verify new tools registered in tool health & doctor
    spec_names = {s.name for s in tool_health.TOOL_SPECS}
    assert {"nmap", "trufflehog", "gitleaks", "gitdorker", "whois"} <= spec_names
    doc_names = {t[0] for t in doctor.EXTERNAL_TOOLS}
    assert {"nmap", "trufflehog", "gitleaks", "gitdorker", "whois"} <= doc_names


def test_company_flag_triggers_active_bruteforce_and_recon_even_with_endpoints_mode(monkeypatch, tmp_path, clean_env):
    """Ensure passing --company enables active subdomain brute forcing & full recon suite by default."""
    state = {"bf_words": 0, "recon_called": False}
    monkeypatch.setattr(engine, "fetch_crtsh_org", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "fetch_reversewhois_viewdns", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "fetch_theharvester", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "fetch_shodan_org", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "fetch_censys_org", lambda *a, **kw: [])
    monkeypatch.setattr(
        engine,
        "bruteforce_subdomains",
        lambda dom, wl, **kw: (state.__setitem__("bf_words", len(wl)) or ["portal.acme.com"]),
    )
    monkeypatch.setattr(
        engine,
        "MultiResolver",
        lambda *a, **kw: MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, n, t: (DnsStatus.RESOLVED, ["203.0.113.55"]) if r == "A" else (DnsStatus.NO_DATA, [])),
    )
    monkeypatch.setattr(endpoints, "fetch_wayback_cdx_detailed", lambda *a, **kw: SourceFetchResult("wayback_cdx", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_commoncrawl_detailed", lambda *a, **kw: SourceFetchResult("CommonCrawl", True, items=[]))
    monkeypatch.setattr(endpoints, "fetch_otx_full", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_urlscan", lambda *a, **kw: [])
    monkeypatch.setattr(endpoints, "fetch_robots_and_sitemaps", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "run_comprehensive_recon", lambda *a, **kw: (state.__setitem__("recon_called", True) or {"enabled": True, "whois": {}, "dns_mx_audit": {}, "reverse_ip": [], "shodan_censys_services": [], "emails": [], "email_source_stats": {}, "github_recon": {}, "senior_management": [], "port_scan": {"status": "skipped", "detail": "", "scans": []}}))

    rc = main(["acme.com", "--mode", "endpoints", "--company", "Acme Corp", "--no-external-tools", "--no-http-probe", "--no-takeover", "-o", str(tmp_path / "co_out")])
    assert rc == 0
    assert state["bf_words"] >= 1000
    assert state["recon_called"] is True


def test_reverse_ip_uses_censys_v3_pat_bearer_auth():
    fake_pat = "censys_" + "HostLookupPat1234567"
    fake_org = "22222222-3333-4444-5555-666666666666"
    seen = []

    def fake_http(method, url, headers=None, params=None, **kw):
        seen.append((method, url, dict(headers or {}), params))
        if "api.platform.censys.io/v3/global/asset/host/" in url:
            return _FakeResp(
                200,
                json_data={
                    "result": {
                        "resource": {
                            "services": [
                                {"port": 443, "protocol": "TLS", "service_name": "HTTPS"},
                                {"port": 8443, "protocol": "HTTP"},
                            ]
                        }
                    }
                },
            )
        return _FakeResp(404)

    res = recon.reverse_ip_and_shodan_censys_enum(
        "example.com",
        {"example.com": ["203.0.113.10"]},
        api_keys={"censys_token": fake_pat, "censys_org_id": fake_org},
        http_fn=fake_http,
        ptr_fn=lambda ip: "",
    )
    assert res["censys_configured"] is True
    censys_entries = [c for c in res["shodan_censys_services"] if c["provider"] == "Censys API v3"]
    assert len(censys_entries) == 1
    assert censys_entries[0]["ports"] == [443, 8443]
    req = next(s for s in seen if "api.platform.censys.io" in s[1])
    assert req[2]["Authorization"] == f"Bearer {fake_pat}"
    assert req[2]["X-Organization-ID"] == fake_org
    assert req[2]["Accept"] == "application/vnd.censys.api.v3.host.v1+json"
    assert req[3] == {"organization_id": fake_org}


def test_nmap_defaults_to_no_timeout_and_stops_on_unreachable():
    seen_timeouts = []

    def fake_sub(cmd, timeout=None, logger=None):
        seen_timeouts.append(timeout)
        if "198.51.100.99" in cmd:
            return SubprocessOutcome(1, "Note: Host seems down.\nNmap done: 1 IP address (0 hosts up)", "Network is unreachable")
        return SubprocessOutcome(0, "22/tcp open ssh OpenSSH 9.6\n", "")

    res = recon.run_nmap_port_scans(
        {"a.example.com": ["203.0.113.10"], "b.example.com": ["198.51.100.99"]},
        timeout_per_host=0,
        find_exe_fn=lambda _: "/usr/bin/nmap",
        subproc_fn=fake_sub,
    )
    assert seen_timeouts == [None, None]
    by_ip = {s["ip"]: s for s in res["scans"]}
    assert by_ip["203.0.113.10"]["unreachable"] is False
    assert by_ip["203.0.113.10"]["open_ports"][0]["port"] == 22
    assert by_ip["198.51.100.99"]["unreachable"] is True
    assert by_ip["198.51.100.99"]["error"] == "host unreachable"
