"""Tests for multi-nameserver discovery and DNS zone transfer (AXFR) auditing."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from endpointgalaxy import dns_engine
from endpointgalaxy.cli import main
from endpointgalaxy.dns_engine import (
    MultiResolver,
    attempt_zone_transfer,
    attempt_zone_transfer_detailed,
    discover_nameservers,
)
from endpointgalaxy.models import DnsStatus
from endpointgalaxy.recon import audit_nameservers_and_zone_transfers, run_comprehensive_recon
from endpointgalaxy.reporting import (
    _tone_for_value,
    build_docx_bytes,
    build_juicy_highlights,
    build_pdf_bytes,
    print_segmented_cli_report,
    render_html_report,
    write_all_reports,
)


def test_discover_nameservers_merges_dns_and_extra_and_resolves_ips():
    def mock_query(hostname, rdtype, ns, timeout):
        if hostname == "example.com" and rdtype == "NS":
            return DnsStatus.RESOLVED, ["ns1.example.com.", "NS2.EXAMPLE.COM"]
        if hostname == "ns1.example.com" and rdtype == "A":
            return DnsStatus.RESOLVED, ["198.51.100.1"]
        if hostname == "ns2.example.com" and rdtype == "A":
            return DnsStatus.RESOLVED, ["198.51.100.2"]
        if hostname == "ns3.dangling.net" and rdtype == "A":
            return DnsStatus.NXDOMAIN, []
        return DnsStatus.NO_DATA, []

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)
    entries = discover_nameservers(
        "example.com",
        resolver=res,
        extra_nameservers=["NS2.example.com.", "ns3.dangling.net"],
        allow_external_tools=False,
    )
    by_name = {e["nameserver"]: e for e in entries}
    assert set(by_name.keys()) == {"ns1.example.com", "ns2.example.com", "ns3.dangling.net"}
    assert by_name["ns1.example.com"]["ips"] == ["198.51.100.1"]
    assert by_name["ns1.example.com"]["resolvable"] is True
    assert by_name["ns2.example.com"]["sources"] == ["dns:ns", "whois/rdap"]
    assert by_name["ns3.dangling.net"]["status"] == "nxdomain"
    assert by_name["ns3.dangling.net"]["resolvable"] is False


def test_attempt_zone_transfer_detailed_tests_all_ns_and_classifies_statuses():
    def mock_query(hostname, rdtype, ns, timeout):
        if hostname == "example.com" and rdtype == "NS":
            return DnsStatus.RESOLVED, ["ns1.example.com", "ns2.example.com", "ns3.example.com"]
        if hostname == "ns1.example.com" and rdtype == "A":
            return DnsStatus.RESOLVED, ["198.51.100.1"]
        if hostname == "ns2.example.com" and rdtype == "A":
            return DnsStatus.RESOLVED, ["198.51.100.2"]
        if hostname == "ns3.example.com" and rdtype == "A":
            return DnsStatus.NXDOMAIN, []
        return DnsStatus.NO_DATA, []

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)

    class _FakeRdata:
        def __init__(self, text):
            self._text = text

        def __str__(self):
            return self._text

    class _FakeRdataset:
        rdtype = 1  # A

        def __iter__(self):
            return iter([_FakeRdata("203.0.113.5")])

    class _FakeNode:
        rdatasets = [_FakeRdataset()]

    fake_zone = SimpleNamespace(nodes={"@": _FakeNode(), "secret": _FakeNode(), "other.org.": _FakeNode()})

    def fake_xfr(where, zone_name, timeout=10.0):
        if where == "198.51.100.1":
            raise Exception("TransferError: Zone transfer refused (REFUSED)")
        if where == "198.51.100.2":
            return ["raw-xfr"]
        raise RuntimeError(f"unexpected target {where}")

    with (
        patch.object(dns_engine, "_DNSPYTHON_AVAILABLE", True),
        patch("dns.query.xfr", side_effect=fake_xfr),
        patch("dns.zone.from_xfr", return_value=fake_zone),
        patch("dns.rdatatype.to_text", return_value="A"),
    ):
        result = attempt_zone_transfer_detailed("example.com", resolver=res, allow_external_tools=False)

    assert len(result["nameservers"]) == 3
    assert result["vulnerable"] is True
    assert result["vulnerable_servers"] == ["ns2.example.com"]
    assert "example.com" in result["discovered_hosts"]
    assert "secret.example.com" in result["discovered_hosts"]
    assert all("other.org" not in h for h in result["discovered_hosts"])
    status_by_ns = {a["nameserver"]: a["status"] for a in result["attempts"]}
    assert status_by_ns == {
        "ns1.example.com": "refused",
        "ns2.example.com": "vulnerable",
        "ns3.example.com": "unresolvable",
    }

    # Legacy List[str] wrapper returns discovered_hosts cleanly
    with patch.object(dns_engine, "attempt_zone_transfer_detailed", return_value=result):
        assert attempt_zone_transfer("example.com") == result["discovered_hosts"]


def test_attempt_zone_transfer_detailed_dig_fallback():
    def mock_query(hostname, rdtype, ns, timeout):
        if hostname == "example.com" and rdtype == "NS":
            return DnsStatus.RESOLVED, ["ns1.example.com", "ns2.example.com"]
        if hostname.startswith("ns") and rdtype == "A":
            return DnsStatus.RESOLVED, ["198.51.100.10"]
        return DnsStatus.NO_DATA, []

    res = MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query)

    def fake_capture(cmd, timeout=15, logger=None):
        if "@ns1.example.com" in cmd:
            return "; Transfer failed.\n"
        if "@ns2.example.com" in cmd:
            return (
                "; <<>> DiG <<>> AXFR example.com @ns2.example.com\n"
                "internal.example.com. 3600 IN A 203.0.113.42\n"
                "evil.org. 3600 IN A 192.0.2.1\n"
            )
        return ""

    with (
        patch.object(dns_engine, "_DNSPYTHON_AVAILABLE", False),
        patch.object(dns_engine, "find_executable", return_value="/usr/bin/dig"),
        patch.object(dns_engine, "run_subprocess_capture", side_effect=fake_capture),
    ):
        result = attempt_zone_transfer_detailed("example.com", resolver=res, allow_external_tools=True)

    assert result["vulnerable_servers"] == ["ns2.example.com"]
    assert result["discovered_hosts"] == ["internal.example.com"]
    status_by_ns = {a["nameserver"]: a["status"] for a in result["attempts"]}
    assert status_by_ns == {"ns1.example.com": "refused", "ns2.example.com": "vulnerable"}


def test_audit_nameservers_and_zone_transfers_checks_primary_and_company_apexes():
    calls = []

    def fake_zt(dom, *, extra_nameservers=(), **kwargs):
        calls.append((dom, list(extra_nameservers)))
        return {
            "domain": dom,
            "nameservers": [{"nameserver": f"ns1.{dom}", "ips": ["198.51.100.9"], "sources": ["dns:ns"], "resolvable": True}],
            "attempts": [{"nameserver": f"ns1.{dom}", "ips": ["198.51.100.9"], "method": "dnspython", "status": "refused", "record_count": 0, "detail": "refused"}],
            "vulnerable": False,
            "vulnerable_servers": [],
            "discovered_hosts": [],
            "records_count": 0,
            "sample_records": [],
        }

    cached_primary = {
        "domain": "example.com",
        "nameservers": [{"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "sources": ["dns:ns"], "resolvable": True}],
        "attempts": [{"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "method": "dnspython", "status": "refused", "record_count": 0, "detail": "refused"}],
        "vulnerable": False,
        "vulnerable_servers": [],
        "discovered_hosts": [],
        "records_count": 0,
        "sample_records": [],
    }

    # Reuses cached primary when WHOIS lists no extra NS; checks deduplicated company apexes
    zt_list, flat_ns = audit_nameservers_and_zone_transfers(
        "example.com",
        company_domains=["app.example.com", "portal.acme.org", "api.acme.org", "acme.io"],
        whois_nameservers=["ns1.example.com"],
        existing_results=[cached_primary],
        zt_fn=fake_zt,
    )
    assert [c[0] for c in calls] == ["acme.org", "acme.io"]
    assert [z["domain"] for z in zt_list] == ["example.com", "acme.org", "acme.io"]
    assert len(flat_ns) == 3

    # Re-runs primary with extra_nameservers when WHOIS reveals an extra NS missed by DNS
    calls.clear()
    audit_nameservers_and_zone_transfers(
        "example.com",
        company_domains=[],
        whois_nameservers=["ns1.example.com", "ns2.example.com"],
        existing_results=[cached_primary],
        zt_fn=fake_zt,
    )
    assert calls == [("example.com", ["ns1.example.com", "ns2.example.com"])]


def test_run_comprehensive_recon_runs_axfr_unless_disabled():
    args_on = SimpleNamespace(
        timeout=5.0, offline=False, no_external_tools=True,
        no_whois=True, no_dns_audit=True, no_zone_transfer=False,
        no_reverse_ip=True, no_github_recon=True, no_emails=True,
        no_management=True, no_extended_passive=True, no_port_scan=True,
    )
    fake_zt = MagicMock(return_value={
        "domain": "example.com",
        "nameservers": [{"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "sources": ["dns:ns"], "resolvable": True}],
        "attempts": [{"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "method": "dnspython", "status": "refused", "record_count": 0, "detail": "refused"}],
        "vulnerable": False,
        "vulnerable_servers": [],
        "discovered_hosts": [],
        "records_count": 0,
        "sample_records": [],
    })
    out = run_comprehensive_recon("example.com", company="Acme Corp", args=args_on, company_domains=["acme.org"], zt_fn=fake_zt)
    assert [c.args[0] for c in fake_zt.call_args_list] == ["example.com", "acme.org"]
    assert len(out["zone_transfers"]) == 2
    assert len(out["nameservers"]) == 2

    args_off = SimpleNamespace(**{**vars(args_on), "no_zone_transfer": True})
    fake_zt.reset_mock()
    out_off = run_comprehensive_recon("example.com", company="Acme Corp", args=args_off, company_domains=["acme.org"], zt_fn=fake_zt)
    assert fake_zt.call_count == 0
    assert out_off["zone_transfers"] == []


def test_reports_render_ns_axfr_and_promote_vulnerable_to_critical(tmp_path: Path, capsys):
    assert _tone_for_value("vulnerable") == "danger"
    assert _tone_for_value("refused") == "good"
    assert _tone_for_value("connection refused") != "good"

    zt_data = [
        {
            "domain": "example.com",
            "nameservers": [
                {"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "sources": ["dns:ns"], "resolvable": True},
                {"nameserver": "ns2.example.com", "ips": ["198.51.100.2"], "sources": ["whois/rdap"], "resolvable": True},
                {"nameserver": "ns3.dead.example", "ips": [], "sources": ["whois/rdap"], "resolvable": False},
            ],
            "attempts": [
                {"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "method": "dnspython", "status": "refused", "record_count": 0, "detail": "refused"},
                {"nameserver": "ns2.example.com", "ips": ["198.51.100.2"], "method": "dnspython", "status": "vulnerable", "record_count": 12, "detail": "AXFR allowed"},
                {"nameserver": "ns3.dead.example", "ips": [], "method": "dns", "status": "unresolvable", "record_count": 0, "detail": "NXDOMAIN"},
            ],
            "vulnerable": True,
            "vulnerable_servers": ["ns2.example.com"],
            "discovered_hosts": ["internal.example.com"],
            "records_count": 12,
            "sample_records": [],
        }
    ]
    payload = {
        "tool": "EndpointGalaxy",
        "version": "4.14.0",
        "target": "example.com",
        "company": "Acme Corp",
        "mode": "both",
        "generated_at": "2026-12-26T00:00:00+00:00",
        "summary": {"valid_resolved": 1, "nameservers_discovered": 3, "zone_transfer_vulnerable": 1},
        "subdomains": {"valid_resolved": [], "valid_unresolved": [], "potential_wildcard": [], "rejected": []},
        "endpoints": {},
        "recon": {"enabled": True, "zone_transfers": zt_data},
        "zone_transfers": zt_data,
    }
    highlights = build_juicy_highlights(payload)
    assert any(h["category"] == "Zone Transfer (AXFR)" and h["priority"] == "Critical" for h in highlights)
    assert any(h["category"] == "Dangling Nameserver" and h["priority"] == "High" for h in highlights)

    saved = write_all_reports(tmp_path, payload)
    print_segmented_cli_report(payload, quiet=False, saved_paths=saved)
    cli_out = capsys.readouterr().out
    assert "Authoritative Nameservers & DNS Zone Transfer (AXFR)" in cli_out
    assert "ns2.example.com" in cli_out

    html_text = render_html_report(payload)
    assert "7.4b Authoritative Nameservers &amp; DNS Zone Transfer (AXFR)" in html_text
    assert "ns2.example.com" in html_text

    docx_bytes = build_docx_bytes(payload)
    with zipfile.ZipFile(tmp_path / "report.docx") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    ET.fromstring(doc_xml)
    assert doc_xml.count("7.2b Authoritative Nameservers") == 1
    assert docx_bytes[:2] == b"PK"

    pdf_bytes = build_pdf_bytes(payload)
    assert pdf_bytes.startswith(b"%PDF-1.4")


def test_engine_both_mode_records_zone_transfers_with_sole_txt(tmp_path: Path):
    def fake_resolve(self, host):
        return DnsCheckResult(domain=host, status=DnsStatus.RESOLVED, ips=["203.0.113.10"])

    async def fake_gather(hosts, concurrency, timeout):
        return [(h, 200, "tested", "") for h in hosts]

    def fake_collect_sub(sub, args, otx_key, urlscan_key, **kwargs):
        return set(), set(), {}

    zt_mock = {
        "domain": "example.com",
        "nameservers": [{"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "sources": ["dns:ns"], "resolvable": True}],
        "attempts": [{"nameserver": "ns1.example.com", "ips": ["198.51.100.1"], "method": "dnspython", "status": "refused", "record_count": 0, "detail": "refused"}],
        "vulnerable": False,
        "vulnerable_servers": [],
        "discovered_hosts": [],
        "records_count": 0,
        "sample_records": [],
    }
    from endpointgalaxy.models import DnsCheckResult

    with (
        patch("endpointgalaxy.engine.MultiResolver.resolve", fake_resolve),
        patch("endpointgalaxy.engine.gather_domains_detailed", fake_gather),
        patch("endpointgalaxy.engine.collect_for_subdomain", fake_collect_sub),
        patch("endpointgalaxy.engine.attempt_zone_transfer_detailed", return_value=zt_mock),
        patch("endpointgalaxy.engine.check_single_tool", return_value=SimpleNamespace(installed="No")),
    ):
        rc = main([
            "example.com",
            "--mode", "both",
            "--company", "Acme Corp",
            "--no-bruteforce",
            "--no-permutations",
            "--no-passive-apis",
            "--no-external-tools",
            "--no-crawl",
            "--no-js-secrets",
            "--no-takeover",
            "--no-whois",
            "--no-dns-audit",
            "--no-reverse-ip",
            "--no-github-recon",
            "--no-emails",
            "--no-management",
            "--no-extended-passive",
            "--no-port-scan",
            "--skip-preflight",
            "--no-color",
            "--quiet",
            "--json",
            "-o", str(tmp_path),
        ])
    assert rc == 0
    assert sorted(p.name for p in tmp_path.glob("*.txt")) == ["all_endpoints.txt"]
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["nameservers_discovered"] == 1
    assert report["summary"]["zone_transfer_vulnerable"] == 0
    assert report["zone_transfers"][0]["nameservers"][0]["nameserver"] == "ns1.example.com"
