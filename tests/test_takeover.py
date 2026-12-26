"""Tests for non-destructive multi-method subdomain & domain takeover detection."""

from __future__ import annotations

import json
from pathlib import Path

from endpointgalaxy.dns_engine import MultiResolver
from endpointgalaxy.doctor import EXTERNAL_TOOLS
from endpointgalaxy.models import DnsStatus, DomainRecord
from endpointgalaxy.takeover import (
    HttpProbeResult,
    PROVIDER_SIGNATURES,
    check_dangling_mx_and_spf,
    check_dangling_ns_delegation,
    check_subdomain_takeover,
    scan_takeover_candidates,
)
from endpointgalaxy.tool_health import TOOL_SPECS
from endpointgalaxy.utils import SubprocessOutcome


def test_provider_cname_plus_unclaimed_http_fingerprint_is_high():
    rec = DomainRecord(
        domain="docs.example.com",
        dns_status=DnsStatus.RESOLVED,
        resolved_ips=["185.199.108.153"],
        cname_targets=["acme-docs.github.io"],
    )
    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, ns, t: (DnsStatus.RESOLVED, ["185.199.108.153"]))
    finding = check_subdomain_takeover(
        rec,
        "example.com",
        resolver=res,
        http_fetch_fn=lambda h, t: (404, "There isn't a GitHub Pages site here."),
    )
    assert finding is not None
    assert finding.provider == "GitHub Pages"
    assert finding.confidence == "high"
    assert finding.cname_target == "acme-docs.github.io"
    assert finding.detection_source == "dns_cname+http_body"


def test_dangling_provider_cname_nxdomain_is_medium():
    rec = DomainRecord(
        domain="shop.example.com",
        dns_status=DnsStatus.NO_DATA,
        cname_targets=["oldshop.myshopify.com"],
    )
    res = MultiResolver(
        resolvers=["1.1.1.1"],
        use_system_first=False,
        query_fn=lambda h, r, ns, t: (DnsStatus.NXDOMAIN, []) if "myshopify.com" in h else (DnsStatus.NO_DATA, []),
    )
    finding = check_subdomain_takeover(
        rec,
        "example.com",
        resolver=res,
        http_fetch_fn=lambda h, t: (None, ""),
    )
    assert finding is not None
    assert finding.provider == "Shopify"
    assert finding.confidence == "medium"


def test_generic_404_403_nxdomain_without_dangling_cname_are_not_flagged():
    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, ns, t: (DnsStatus.RESOLVED, ["203.0.113.5"]))

    for status_code, body in (
        (404, "<html><body>404 Not Found - nginx</body></html>"),
        (403, "<html><body>403 Forbidden</body></html>"),
        (500, "<html><body>Internal Server Error</body></html>"),
    ):
        rec = DomainRecord(domain="web.example.com", dns_status=DnsStatus.RESOLVED, resolved_ips=["203.0.113.5"])
        assert check_subdomain_takeover(rec, "example.com", resolver=res, http_fetch_fn=lambda h, t, sc=status_code, b=body: (sc, b)) is None

    nx_rec = DomainRecord(domain="old.example.com", dns_status=DnsStatus.NXDOMAIN)
    assert check_subdomain_takeover(nx_rec, "example.com", resolver=res, http_fetch_fn=lambda h, t: (None, "")) is None


def test_nxdomain_subdomain_still_traces_multi_hop_cname_chain():
    def mock_query(hostname, rdtype, ns, timeout):
        if rdtype == "CNAME":
            if hostname == "legacy.example.com":
                return DnsStatus.RESOLVED, ["edge.acme-cdn.net"]
            if hostname == "edge.acme-cdn.net":
                return DnsStatus.RESOLVED, ["old-app.azurewebsites.net"]
        if rdtype == "A" and hostname == "old-app.azurewebsites.net":
            return DnsStatus.NXDOMAIN, []
        return DnsStatus.NO_DATA, []

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)
    nx_rec = DomainRecord(domain="legacy.example.com", dns_status=DnsStatus.NXDOMAIN)
    findings = scan_takeover_candidates([nx_rec], "example.com", resolver=res, allow_external_tools=False)
    assert len(findings) == 1
    assert findings[0].provider == "Microsoft Azure"
    assert findings[0].cname_target == "old-app.azurewebsites.net"
    assert findings[0].confidence == "medium"
    assert findings[0].dns_records["cname_chain"] == ["edge.acme-cdn.net", "old-app.azurewebsites.net"]


def test_http_header_redirect_and_tls_san_evidence_modes():
    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, ns, t: (DnsStatus.RESOLVED, ["203.0.113.9"]))

    # Header match on Vercel
    v_rec = DomainRecord(domain="app.example.com", dns_status=DnsStatus.RESOLVED, cname_targets=["my-app.vercel.app"])
    v_f = check_subdomain_takeover(
        v_rec,
        "example.com",
        resolver=res,
        http_probe_fn=lambda h, t: HttpProbeResult(status=404, body="", headers={"x-vercel-error": "DEPLOYMENT_NOT_FOUND"}),
    )
    assert v_f is not None and v_f.confidence == "high" and v_f.detection_source == "dns_cname+http_header"

    # Redirect Location match on Squarespace
    sq_rec = DomainRecord(domain="brand.example.com", dns_status=DnsStatus.RESOLVED, cname_targets=["ext-cust.squarespace.com"])
    sq_f = check_subdomain_takeover(
        sq_rec,
        "example.com",
        resolver=res,
        http_probe_fn=lambda h, t: HttpProbeResult(status=302, location="https://error.squarespace.com/missing"),
    )
    assert sq_f is not None and sq_f.confidence == "high" and sq_f.detection_source == "dns_cname+http_redirect"

    # TLS SAN default provider cert corroboration -> potential
    tls_rec = DomainRecord(domain="api.example.com", dns_status=DnsStatus.RESOLVED, cname_targets=["old-api.herokuapp.com"])
    tls_f = check_subdomain_takeover(
        tls_rec,
        "example.com",
        resolver=res,
        http_probe_fn=lambda h, t: HttpProbeResult(status=200, body="ok", tls_sans=["*.herokuapp.com"]),
    )
    assert tls_f is not None and tls_f.confidence == "potential" and tls_f.detection_source == "dns_cname+tls_san"


def test_dangling_ns_delegation_mx_and_spf_include_detection():
    def mock_query(hostname, rdtype, ns, timeout):
        if hostname == "example.com" and rdtype == "NS":
            return DnsStatus.RESOLVED, ["ns1.dead-dns-vendor.net", "ns2.live-dns.net"]
        if hostname == "dev.example.com" and rdtype == "NS":
            return DnsStatus.RESOLVED, ["ns1.dead-subzone.net"]
        if hostname == "example.com" and rdtype == "MX":
            return DnsStatus.RESOLVED, ["10 mail.abandoned-mx.net.", "0 ."]
        if hostname == "example.com" and rdtype == "TXT":
            return DnsStatus.RESOLVED, ['"v=spf1 include:_spf.abandoned-esp.net include:%{i}.macro.net -all"']
        if rdtype == "A":
            if hostname in ("ns1.dead-dns-vendor.net", "ns1.dead-subzone.net", "mail.abandoned-mx.net", "_spf.abandoned-esp.net"):
                return DnsStatus.NXDOMAIN, []
            if hostname == "ns2.live-dns.net":
                return DnsStatus.RESOLVED, ["198.51.100.5"]
        return DnsStatus.NO_DATA, []

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)
    ns_sub = check_dangling_ns_delegation("dev.example.com", "example.com", res, ignore_ns={"ns2.live-dns.net"})
    assert ns_sub is not None and ns_sub.confidence == "high" and ns_sub.detection_source == "dns_ns_delegation"

    mx_spf = check_dangling_mx_and_spf("example.com", "example.com", res)
    sources = {f.detection_source for f in mx_spf}
    assert sources == {"dns_mx_nxdomain", "dns_spf_nxdomain"}


def test_external_subzy_and_subjack_corroboration_and_registry(tmp_path: Path):
    assert "subzy" in {s.name for s in TOOL_SPECS} and "subjack" in {s.name for s in TOOL_SPECS}
    assert "subzy" in {n for n, _, _ in EXTERNAL_TOOLS} and "subjack" in {n for n, _, _ in EXTERNAL_TOOLS}
    assert len(PROVIDER_SIGNATURES) >= 40

    def fake_finder(names):
        if "subzy" in names:
            return "/tools/subzy"
        if "subjack" in names:
            return "/tools/subjack"
        return None

    def fake_subproc(cmd, timeout=120, logger=None):
        if cmd[0] == "/tools/subzy":
            out_path = Path(cmd[cmd.index("--output") + 1])
            out_path.write_text(json.dumps([
                {"subdomain": "pages.example.com", "status": "vulnerable", "service": "GitHub Pages"},
                {"subdomain": "other.org", "status": "vulnerable", "service": "AWS S3"},
            ]), encoding="utf-8")
            return SubprocessOutcome(returncode=0, stdout="", stderr="")
        if cmd[0] == "/tools/subjack":
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("[Fastly] cdn.example.com\n[Not Vulnerable] ok.example.com\n", encoding="utf-8")
            return SubprocessOutcome(returncode=0, stdout="", stderr="")
        return SubprocessOutcome(returncode=1, stdout="", stderr="")

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=lambda h, r, ns, t: (DnsStatus.NO_DATA, []))
    recs = [
        DomainRecord(domain="pages.example.com", dns_status=DnsStatus.RESOLVED, resolved_ips=["185.199.108.153"]),
        DomainRecord(domain="cdn.example.com", dns_status=DnsStatus.RESOLVED, resolved_ips=["151.101.1.1"]),
    ]
    findings = scan_takeover_candidates(
        recs,
        "example.com",
        resolver=res,
        http_probe_fn=lambda h, t: HttpProbeResult(status=200, body="normal"),
        allow_external_tools=True,
        find_exe_fn=fake_finder,
        subproc_fn=fake_subproc,
    )
    by_sub = {f.subdomain: f for f in findings}
    assert set(by_sub.keys()) == {"pages.example.com", "cdn.example.com"}
    assert by_sub["pages.example.com"].detection_source == "external:subzy"
    assert by_sub["cdn.example.com"].detection_source == "external:subjack"
