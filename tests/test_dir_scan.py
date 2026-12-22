"""Tests for optional PathPlunderer / Dirb directory scanning (--dir-scan)."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from endpointgalaxy.cli import main
from endpointgalaxy.dir_scan import (
    parse_dirb_output,
    parse_pathplunderer_jsonl,
    run_dir_scan,
    select_alive_dir_targets,
)
from endpointgalaxy.doctor import EXTERNAL_TOOLS
from endpointgalaxy.models import DnsCheckResult, DnsStatus
from endpointgalaxy.reporting import (
    build_docx_bytes,
    build_pdf_bytes,
    print_segmented_cli_report,
    render_html_report,
    write_all_reports,
)
from endpointgalaxy.tool_health import TOOL_SPECS
from endpointgalaxy.utils import SubprocessOutcome


def test_select_alive_dir_targets_filters_maps_and_caps():
    alive_urls = [
        ("https://example.com/", 200),
        ("https://example.com/admin/index.php?ref=1#top", 302),
        ("https://example.com/portal/login.html", 200),
        ("https://example.com/forbidden/", 403),
        ("https://example.com/missing/", 404),
        ("https://example.com/error/", 500),
        ("https://example.com/untested/", None),
        ("https://example.com/static/app.js", 200),
        ("https://example.com/assets/logo.png", 200),
        ("https://example.com/data/config.json", 200),
        ("https://example.com/docs/manual.pdf", 200),
        ("https://other.com/admin/", 200),
        ("https://api.example.com/v1", 200),
        ("https://api.example.com/v1/", 200),
        ("https://dev.example.com/app/", 200),
    ]
    targets = select_alive_dir_targets(alive_urls, "example.com", max_targets=3)
    assert targets == [
        "https://example.com/",
        "https://example.com/admin/",
        "https://example.com/portal/",
    ]
    all_targets = select_alive_dir_targets(alive_urls, "example.com", max_targets=10)
    assert "https://api.example.com/v1/" in all_targets
    assert "https://dev.example.com/app/" in all_targets
    assert all("other.com" not in t for t in all_targets)


def test_parse_pathplunderer_jsonl_masks_secrets_and_enforces_scope():
    fake_secret_1 = "tok_" + "SecretValueABCDE12345"
    fake_secret_2 = "key_" + "AnotherValueXYZ98765"
    fake_secret_3 = "str_" + "PlainSecretEntry54321"
    raw = "\n".join([
        "not json at all",
        json.dumps({
            "url": "https://example.com/admin/",
            "status": 200,
            "size": 1024,
            "content_type": "text/html",
            "note": "open dir",
            "secrets": [
                {"type": "API Token", "value": fake_secret_1},
                {"type": "Alt Key", "secret": fake_secret_2},
                fake_secret_3,
            ],
        }),
        json.dumps({
            "url": "https://evil.com/secret/",
            "status": 200,
            "size": 500,
            "secrets": [{"type": "Leak", "value": "should_be_dropped"}],
        }),
    ])
    findings, secrets = parse_pathplunderer_jsonl(raw, "example.com")
    assert len(findings) == 1
    assert findings[0]["url"] == "https://example.com/admin"
    assert findings[0]["status"] == 200
    assert len(secrets) == 3
    for raw_val in (fake_secret_1, fake_secret_2, fake_secret_3):
        assert all(raw_val not in s["masked_value"] for s in secrets)


def test_parse_dirb_output_handles_entries_directories_and_scope():
    raw = "\n".join([
        "---- Scanning URL: https://example.com/ ----",
        "+ https://example.com/robots.txt (CODE:200|SIZE:68)",
        "+ https://example.com/robots.txt (CODE:200|SIZE:68)",
        "==> DIRECTORY: https://example.com/admin/",
        "+ https://outofscope.org/secret (CODE:200|SIZE:120)",
    ])
    findings = parse_dirb_output(raw, "example.com")
    urls = [f["url"] for f in findings]
    assert urls == ["https://example.com/robots.txt", "https://example.com/admin"]
    assert findings[0]["status"] == 200
    assert findings[0]["size"] == 68
    assert findings[1]["content_type"] == "directory"


def test_run_dir_scan_auto_prefers_pathplunderer_without_bypass_flags(tmp_path: Path):
    wl = tmp_path / "custom_wl.txt"
    wl.write_text("admin\napi\n", encoding="utf-8")
    fake_tok = "eg_" + "FakeUnitSecretValue000999"
    recorded_cmds = []

    def fake_finder(names):
        if "pathplunderer" in names:
            return "/tools/pathplunderer"
        if "dirb" in names:
            return "/usr/bin/dirb"
        return None

    def fake_subproc(cmd, timeout=180, logger=None):
        recorded_cmds.append(list(cmd))
        out_idx = cmd.index("--jsonl") + 1
        Path(cmd[out_idx]).write_text(
            json.dumps({
                "url": "https://example.com/console/",
                "status": 200,
                "size": 2048,
                "content_type": "text/html",
                "secrets": [{"type": "Token", "value": fake_tok}],
            }) + "\n",
            encoding="utf-8",
        )
        return SubprocessOutcome(returncode=0, stdout="", stderr="")

    res = run_dir_scan(
        [("https://example.com/", 200)],
        "example.com",
        tool_choice="auto",
        wordlist=str(wl),
        max_targets=5,
        threads=8,
        timeout_per_target=60,
        find_exe_fn=fake_finder,
        subproc_fn=fake_subproc,
    )
    assert res["status"] == "completed"
    assert res["tool_used"] == "pathplunderer"
    assert len(recorded_cmds) == 1
    cmd = recorded_cmds[0]
    assert cmd[0] == "/tools/pathplunderer"
    assert "-m" in cmd and cmd[cmd.index("-m") + 1] == "dir"
    assert "-w" in cmd and cmd[cmd.index("-w") + 1] == str(wl)
    assert "--secrets" in cmd
    assert "--bypass-403" not in cmd
    assert "--bypass-only" not in cmd
    assert len(res["findings"]) == 1
    assert res["findings"][0]["url"] == "https://example.com/console"
    assert len(res["secrets_masked"]) == 1
    assert fake_tok not in res["secrets_masked"][0]["masked_value"]


def test_run_dir_scan_auto_falls_back_to_dirb():
    recorded_cmds = []

    def fake_finder(names):
        return "/usr/bin/dirb" if "dirb" in names else None

    def fake_subproc(cmd, timeout=180, logger=None):
        recorded_cmds.append(list(cmd))
        return SubprocessOutcome(
            returncode=0,
            stdout="+ https://example.com/backup (CODE:200|SIZE:444)\n",
            stderr="",
        )

    res = run_dir_scan(
        [("https://example.com/", 200)],
        "example.com",
        tool_choice="auto",
        find_exe_fn=fake_finder,
        subproc_fn=fake_subproc,
    )
    assert res["status"] == "completed"
    assert res["tool_used"] == "dirb"
    assert recorded_cmds[0][0] == "/usr/bin/dirb"
    assert "-S" in recorded_cmds[0]
    assert "-o" in recorded_cmds[0]
    assert res["findings"][0]["url"] == "https://example.com/backup"


def test_run_dir_scan_disabled_missing_skipped_and_errors():
    assert run_dir_scan([], "example.com", tool_choice="")["status"] == "disabled"
    assert run_dir_scan([("https://example.com/", 200)], "example.com", allow_external_tools=False)["status"] == "skipped"
    assert run_dir_scan([("https://example.com/", 200)], "example.com", find_exe_fn=lambda _: None)["status"] == "missing"
    assert run_dir_scan(
        [("https://example.com/", 403)],
        "example.com",
        find_exe_fn=lambda _: "/usr/bin/dirb",
    )["status"] == "skipped"

    err_res = run_dir_scan(
        [("https://example.com/", 200), ("https://api.example.com/", 200)],
        "example.com",
        tool_choice="dirb",
        find_exe_fn=lambda _: "/usr/bin/dirb",
        subproc_fn=lambda cmd, timeout=180, logger=None: (
            SubprocessOutcome(returncode=1, stdout="", stderr="", timed_out=True)
            if "api.example.com" in cmd[1]
            else SubprocessOutcome(returncode=2, stdout="", stderr="network error")
        ),
    )
    assert err_res["status"] == "completed"
    assert len(err_res["errors"]) == 2


def test_tool_specs_and_doctor_register_pathplunderer_and_dirb():
    spec_names = {s.name for s in TOOL_SPECS}
    doc_names = {name for name, _, _ in EXTERNAL_TOOLS}
    assert "pathplunderer" in spec_names and "dirb" in spec_names
    assert "pathplunderer" in doc_names and "dirb" in doc_names


def test_reports_render_segment_10_for_dir_scan(tmp_path: Path, capsys):
    payload = {
        "tool": "EndpointGalaxy",
        "version": "4.8.0",
        "target": "example.com",
        "company": "",
        "mode": "endpoints",
        "generated_at": "2026-12-22T00:00:00+00:00",
        "summary": {"in_scope_endpoints": 1, "dir_scan_findings": 1},
        "subdomains": {"valid_resolved": [], "valid_unresolved": [], "potential_wildcard": [], "rejected": []},
        "endpoints": {"in_scope": ["https://example.com/console/"]},
        "dir_scan": {
            "enabled": True,
            "tool_requested": "auto",
            "tool_used": "pathplunderer",
            "status": "completed",
            "detail": "scanned 1 alive target(s) via pathplunderer (1 finding(s))",
            "targets_scanned": ["https://example.com/"],
            "findings": [{
                "target": "https://example.com/",
                "tool": "pathplunderer",
                "url": "https://example.com/console/",
                "status": 200,
                "size": 1200,
                "content_type": "text/html",
                "note": "interesting",
            }],
            "secrets_masked": [{
                "type": "Token",
                "masked_value": "eg_F***0999",
                "url": "https://example.com/console/",
            }],
            "errors": ["https://example.com/slow/: timed out"],
        },
    }
    saved = write_all_reports(tmp_path, payload)
    print_segmented_cli_report(payload, quiet=False, saved_paths=saved)
    cli_out = capsys.readouterr().out
    assert "DIRECTORY SCANNING (PATHPLUNDERER)" in cli_out
    assert "https://example.com/console/" in cli_out
    assert "eg_F***0999" in cli_out

    html_text = render_html_report(payload)
    assert 'id="sec-dir-scan"' in html_text
    assert "10. Optional Directory Scanning (pathplunderer)" in html_text

    docx_bytes = build_docx_bytes(payload)
    with zipfile.ZipFile(tmp_path / "report.docx") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8")
    ET.fromstring(doc_xml)
    assert doc_xml.count("10. Optional Directory Scanning (pathplunderer)") == 1
    assert docx_bytes[:2] == b"PK"

    pdf_bytes = build_pdf_bytes(payload)
    assert pdf_bytes.startswith(b"%PDF-1.4")


def test_end_to_end_engine_dir_scan_merges_endpoints_and_keeps_sole_txt(tmp_path: Path):
    def fake_resolve(self, host):
        return DnsCheckResult(domain=host, status=DnsStatus.RESOLVED, ips=["203.0.113.10"])

    async def fake_gather_domains(hosts, concurrency, timeout):
        return [(h, 200, "tested", f"https://{h}/") for h in hosts]

    def fake_collect_sub(sub, args, otx_key, urlscan_key, **kwargs):
        agg = kwargs.get("aggregator")
        if agg is not None:
            agg.add_urls("wayback", [f"https://{sub}/home"])
        return {f"https://{sub}/home"}, set(), {"wayback": 1}

    def fake_dir_scan(alive_urls, scope_root, **kwargs):
        return {
            "enabled": True,
            "tool_requested": kwargs.get("tool_choice", "auto"),
            "tool_used": "pathplunderer",
            "status": "completed",
            "detail": "scanned 1 alive target(s) via pathplunderer (1 finding(s))",
            "targets_scanned": ["https://example.com/"],
            "findings": [{
                "target": "https://example.com/",
                "tool": "pathplunderer",
                "url": "https://example.com/discovered-dir/",
                "status": 200,
                "size": 500,
                "content_type": "text/html",
                "note": "dir",
            }],
            "secrets_masked": [],
            "errors": [],
        }

    with (
        patch("endpointgalaxy.engine.MultiResolver.resolve", fake_resolve),
        patch("endpointgalaxy.engine.gather_domains_detailed", fake_gather_domains),
        patch("endpointgalaxy.engine.collect_for_subdomain", fake_collect_sub),
        patch("endpointgalaxy.engine.run_dir_scan", fake_dir_scan),
        patch("endpointgalaxy.engine.check_single_tool", return_value=SimpleNamespace(installed="No")),
    ):
        rc = main([
            "example.com",
            "--mode", "endpoints",
            "--dir-scan", "auto",
            "--no-crawl",
            "--no-js-secrets",
            "--skip-preflight",
            "--no-takeover",
            "--no-color",
            "--quiet",
            "--json",
            "-o", str(tmp_path),
        ])
    assert rc == 0
    txt_files = sorted(p.name for p in tmp_path.glob("*.txt"))
    assert txt_files == ["all_endpoints.txt"]
    all_eps = (tmp_path / "all_endpoints.txt").read_text(encoding="utf-8")
    assert "https://example.com/discovered-dir" in all_eps
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["dir_scan_findings"] == 1
    assert report["dir_scan"]["tool_used"] == "pathplunderer"
    assert "potentially_vulnerable_or_interesting" in report
    assert report["summary"]["highlights_count"] == len(report["potentially_vulnerable_or_interesting"])
    assert any(h["category"] == "Dir-Scan Hit" for h in report["potentially_vulnerable_or_interesting"])
    assert (tmp_path / "report.html").is_file()
    assert (tmp_path / "report.docx").is_file()
    assert (tmp_path / "report.pdf").is_file()
