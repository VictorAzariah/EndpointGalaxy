"""Tests for optional Nuclei scanning on alive domains (--nuclei)."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from endpointgalaxy.cli import main
from endpointgalaxy.doctor import EXTERNAL_TOOLS
from endpointgalaxy.models import DnsCheckResult, DnsStatus
from endpointgalaxy.nuclei_scan import (
    DEFAULT_EXCLUDED_TAGS,
    parse_nuclei_jsonl,
    run_nuclei_scan,
    select_alive_domains_for_nuclei,
)
from endpointgalaxy.reporting import (
    build_docx_bytes,
    build_juicy_highlights,
    build_pdf_bytes,
    print_segmented_cli_report,
    render_html_report,
    write_all_reports,
)
from endpointgalaxy.tool_health import TOOL_SPECS
from endpointgalaxy.utils import SubprocessOutcome


def test_select_alive_domains_for_nuclei_filters_scope_schemes_and_cap():
    host_http_map = {
        "example.com": (200, "tested"),
        "app.example.com": (302, "tested"),
        "admin.example.com": (403, "tested"),
        "api.example.com": (404, "tested"),
        "down.example.com": (None, "timeout"),
        "tlsbad.example.com": (None, "tls_error"),
        "untested.example.com": (None, "not_tested"),
        "evil.com": (200, "tested"),
        "corp.example.org": (200, "tested"),
    }
    domain_hosts = [
        {"host": "APP.EXAMPLE.COM", "http_status": 302, "probe_status": "tested"},
        {"host": "srv.example.com", "http_status": 500, "probe_status": "tested"},
    ]
    targets = select_alive_domains_for_nuclei(
        domain_hosts,
        host_http_map,
        "example.com",
        known_schemes={"api.example.com": "http"},
        company_domains=["corp.example.org"],
        strict_scope=False,
        max_targets=10,
    )
    assert targets == [
        "https://admin.example.com",
        "http://api.example.com",
        "https://app.example.com",
        "https://corp.example.org",
        "https://example.com",
        "https://srv.example.com",
    ]
    strict_targets = select_alive_domains_for_nuclei(
        domain_hosts,
        host_http_map,
        "example.com",
        company_domains=["corp.example.org"],
        strict_scope=True,
        max_targets=2,
    )
    assert strict_targets == ["https://admin.example.com", "https://api.example.com"]


def test_parse_nuclei_jsonl_enforces_scope_masks_extracted_and_sorts():
    secret_val = "tok_" + "SensitiveNucleiExtract987654"
    raw = "\n".join([
        "not json",
        json.dumps({
            "template-id": "http-missing-security-headers",
            "info": {"name": "Missing Security Headers", "severity": "info", "tags": ["misconfig", "headers"]},
            "host": "https://example.com",
            "matched-at": "https://example.com/",
            "matcher-name": "strict-transport-security",
        }),
        json.dumps({
            "template-id": "exposed-env-file",
            "info": {
                "name": "Exposed .env File",
                "severity": "critical",
                "description": "Environment file exposed",
                "tags": "exposure,config",
                "classification": {"cve-id": ["CVE-2026-0001"], "cwe-id": ["CWE-200"], "cvss-score": 9.1},
                "reference": ["https://example.com/advisory"],
            },
            "type": "http",
            "host": "https://app.example.com",
            "matched-at": "https://app.example.com/.env",
            "matcher-name": "env-keys",
            "extracted-results": [secret_val, "short"],
            "curl-command": "curl -s https://app.example.com/.env",
        }),
        json.dumps({
            "template-id": "exposed-env-file",
            "info": {"name": "Exposed .env File", "severity": "critical"},
            "host": "https://app.example.com",
            "matched-at": "https://app.example.com/.env",
            "matcher-name": "env-keys",
        }),
        json.dumps({
            "template-id": "out-of-scope-hit",
            "info": {"name": "Should Drop", "severity": "high"},
            "host": "https://other.org",
            "matched-at": "https://other.org/admin",
        }),
    ])
    findings = parse_nuclei_jsonl(raw, "example.com")
    assert len(findings) == 2
    assert findings[0]["severity"] == "critical"
    assert findings[0]["template_id"] == "exposed-env-file"
    assert findings[0]["cve_ids"] == ["CVE-2026-0001"]
    assert findings[0]["cwe_ids"] == ["CWE-200"]
    assert findings[0]["cvss_score"] == 9.1
    assert "curl_command" not in findings[0]
    assert all(secret_val not in e for e in findings[0]["extracted_masked"])
    assert findings[0]["extracted_masked"][1] == "***"
    assert findings[1]["severity"] == "info"
    assert findings[1]["tags"] == ["misconfig", "headers"]


def test_run_nuclei_scan_states_and_command_flags(tmp_path: Path):
    assert run_nuclei_scan([], {}, "example.com", enabled=False)["status"] == "disabled"
    assert run_nuclei_scan([], {}, "example.com", enabled=True, allow_external_tools=False)["status"] == "skipped"
    assert run_nuclei_scan([], {"example.com": (200, "tested")}, "example.com", enabled=True, find_exe_fn=lambda _: None)["status"] == "missing"
    assert run_nuclei_scan([], {"example.com": (None, "timeout")}, "example.com", enabled=True, find_exe_fn=lambda _: "/bin/nuclei")["status"] == "skipped"

    tpl_dir = tmp_path / "custom_templates"
    tpl_dir.mkdir()
    captured = {}

    def fake_subproc(cmd, timeout=None, logger=None):
        captured["cmd"] = list(cmd)
        captured["timeout"] = timeout
        out_idx = cmd.index("-o") + 1
        out_file = Path(cmd[out_idx])
        l_idx = cmd.index("-l") + 1
        captured["targets"] = Path(cmd[l_idx]).read_text(encoding="utf-8").splitlines()
        out_file.write_text(
            json.dumps({
                "template-id": "git-config",
                "info": {"name": "Git Config Exposure", "severity": "medium"},
                "host": "https://example.com",
                "matched-at": "https://example.com/.git/config",
            }) + "\n",
            encoding="utf-8",
        )
        return SubprocessOutcome(returncode=0, stdout="", stderr="")

    res = run_nuclei_scan(
        [],
        {"example.com": (200, "tested"), "down.example.com": (None, "timeout")},
        "example.com",
        enabled=True,
        severity="Critical,High,Medium",
        tags="exposure,misconfig",
        exclude_tags=DEFAULT_EXCLUDED_TAGS,
        templates=str(tpl_dir),
        rate_limit=25,
        concurrency=8,
        timeout=0,
        find_exe_fn=lambda _: "/tools/nuclei",
        subproc_fn=fake_subproc,
    )
    assert res["status"] == "completed"
    assert res["severity_counts"]["medium"] == 1
    assert captured["timeout"] is None
    assert captured["targets"] == ["https://example.com"]
    cmd = captured["cmd"]
    assert cmd[0] == "/tools/nuclei"
    assert "-jsonl" in cmd and "-silent" in cmd and "-nc" in cmd and "-duc" in cmd and "-ni" in cmd
    assert cmd[cmd.index("-severity") + 1] == "critical,high,medium"
    assert cmd[cmd.index("-tags") + 1] == "exposure,misconfig"
    assert cmd[cmd.index("-etags") + 1] == DEFAULT_EXCLUDED_TAGS
    assert cmd[cmd.index("-t") + 1] == str(tpl_dir)
    assert cmd[cmd.index("-rl") + 1] == "25"
    assert cmd[cmd.index("-c") + 1] == "8"

    # Stdout fallback + non-zero exit + timeout warning
    err_res = run_nuclei_scan(
        [],
        {"example.com": (200, "tested")},
        "example.com",
        enabled=True,
        find_exe_fn=lambda _: "/tools/nuclei",
        subproc_fn=lambda cmd, timeout=None, logger=None: SubprocessOutcome(returncode=1, stdout="", stderr="boom"),
    )
    assert err_res["status"] == "completed"
    assert err_res["errors"] and "exit 1" in err_res["errors"][0]

    to_res = run_nuclei_scan(
        [],
        {"example.com": (200, "tested")},
        "example.com",
        enabled=True,
        timeout=30,
        find_exe_fn=lambda _: "/tools/nuclei",
        subproc_fn=lambda cmd, timeout=None, logger=None: SubprocessOutcome(returncode=-1, stdout="", stderr="", timed_out=True),
    )
    assert to_res["timed_out"] is True
    assert any("timed out" in e for e in to_res["errors"])


def test_tool_specs_and_doctor_register_nuclei():
    assert "nuclei" in {s.name for s in TOOL_SPECS}
    assert "nuclei" in {name for name, _, _ in EXTERNAL_TOOLS}


def test_reports_render_segment_11_and_highlights_for_nuclei(tmp_path: Path, capsys):
    payload = {
        "tool": "EndpointGalaxy",
        "version": "4.13.0",
        "target": "example.com",
        "company": "",
        "mode": "subdomains",
        "generated_at": "2026-12-23T00:00:00+00:00",
        "summary": {"valid_resolved": 1, "nuclei_findings": 1},
        "subdomains": {"valid_resolved": [], "valid_unresolved": [], "potential_wildcard": [], "rejected": []},
        "endpoints": {},
        "nuclei_scan": {
            "enabled": True,
            "tool_used": "nuclei",
            "status": "completed",
            "detail": "scanned 1 alive domain(s) via nuclei (1 finding(s))",
            "targets_scanned": ["https://example.com"],
            "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0},
            "findings": [{
                "template_id": "exposed-env-file",
                "name": "Exposed .env File",
                "severity": "critical",
                "host": "example.com",
                "matched_at": "https://example.com/.env",
                "matcher_name": "env",
                "cve_ids": ["CVE-2026-0001"],
                "cwe_ids": ["CWE-200"],
                "extracted_masked": ["tok_***7654"],
            }],
            "errors": ["custom templates path not found"],
        },
    }
    highlights = build_juicy_highlights(payload)
    assert any(h["category"] == "Nuclei Finding" and h["priority"] == "Critical" for h in highlights)

    saved = write_all_reports(tmp_path, payload)
    print_segmented_cli_report(payload, quiet=False, saved_paths=saved)
    cli_out = capsys.readouterr().out
    assert "NUCLEI SCAN (ALIVE DOMAINS)" in cli_out
    assert "exposed-env-file" in cli_out
    assert "CVE-2026-0001" in cli_out

    html_text = render_html_report(payload)
    assert 'id="sec-nuclei"' in html_text
    assert "11. Optional Nuclei Scan (1)" in html_text
    assert "tok_***7654" in html_text

    docx_bytes = build_docx_bytes(payload)
    with zipfile.ZipFile(tmp_path / "report.docx") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    ET.fromstring(doc_xml)
    assert doc_xml.count("11. Optional Nuclei Scan (1)") == 1
    assert docx_bytes[:2] == b"PK"

    pdf_bytes = build_pdf_bytes(payload)
    assert pdf_bytes.startswith(b"%PDF-1.4")


def test_end_to_end_engine_nuclei_subdomains_mode_no_extra_txt(tmp_path: Path):
    def fake_resolve(self, host):
        return DnsCheckResult(domain=host, status=DnsStatus.RESOLVED, ips=["203.0.113.10"])

    async def fake_gather_domains(hosts, concurrency, timeout):
        return [(h, 200, "tested", "") for h in hosts]

    captured = {}

    def fake_nuclei(domain_hosts, host_http_map, scope_root, **kwargs):
        captured["host_http_map"] = dict(host_http_map)
        captured["severity"] = kwargs.get("severity")
        return {
            "enabled": True,
            "tool_used": "nuclei",
            "status": "completed",
            "detail": "scanned 1 alive domain(s) via nuclei (1 finding(s))",
            "targets_scanned": ["https://example.com"],
            "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "unknown": 0},
            "findings": [{
                "template_id": "git-config",
                "name": "Git Config",
                "severity": "high",
                "host": "example.com",
                "matched_at": "https://example.com/.git/config",
                "matcher_name": "",
                "cve_ids": [],
                "cwe_ids": [],
                "extracted_masked": [],
            }],
            "errors": [],
            "timed_out": False,
        }

    with (
        patch("endpointgalaxy.engine.MultiResolver.resolve", fake_resolve),
        patch("endpointgalaxy.engine.gather_domains_detailed", fake_gather_domains),
        patch("endpointgalaxy.engine.run_nuclei_scan", fake_nuclei),
        patch("endpointgalaxy.engine.check_single_tool", return_value=SimpleNamespace(installed="No")),
    ):
        rc = main([
            "example.com",
            "--mode", "subdomains",
            "--no-bruteforce",
            "--no-permutations",
            "--no-passive-apis",
            "--no-external-tools",
            "--no-crawl",
            "--no-js-secrets",
            "--no-takeover",
            "--skip-preflight",
            "--nuclei",
            "--nuclei-severity", "critical,high",
            "--no-color",
            "--quiet",
            "--json",
            "-o", str(tmp_path),
        ])
    assert rc == 0
    assert list(tmp_path.glob("*.txt")) == []
    assert "example.com" in captured["host_http_map"]
    assert captured["severity"] == "critical,high"
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["nuclei_findings"] == 1
    assert report["nuclei_scan"]["tool_used"] == "nuclei"
    assert any(h["category"] == "Nuclei Finding" for h in report["potentially_vulnerable_or_interesting"])
    assert (tmp_path / "report.html").is_file()
    assert (tmp_path / "report.docx").is_file()
    assert (tmp_path / "report.pdf").is_file()
