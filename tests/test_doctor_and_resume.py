"""Tests for --doctor diagnostics, scan outputs, JSON reporting, and scan resumption."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

from endpointgalaxy import doctor, engine
from endpointgalaxy.cli import main
from endpointgalaxy.dns_engine import MultiResolver, WildcardDetector
from endpointgalaxy.models import DnsStatus, ValidationCategory
from endpointgalaxy.state import ScanCheckpoint


def test_doctor_offline_json_and_secret_redaction(monkeypatch, capsys, tmp_path):
    secret_val = "SUPER_SECRET_SHODAN_TOKEN_987654"
    monkeypatch.setenv("SHODAN_API_KEY", secret_val)

    code, report = doctor.run_doctor(output_dir=str(tmp_path), offline=True, json_output=True)
    assert code == 0
    raw_out = capsys.readouterr().out
    assert secret_val not in raw_out
    parsed = json.loads(raw_out)
    assert parsed["output_directory"]["writable"] is True
    shodan_entry = next(x for x in parsed["api_keys"] if x["key"] == "shodan")
    assert shodan_entry["configured"] is True
    assert set(shodan_entry.keys()) == {"key", "label", "env_var", "flag", "configured"}


def test_doctor_cli_flag(capsys, tmp_path):
    rc = main(["--doctor", "--offline", "-o", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Environment Diagnostics" in out
    assert "Core environment is healthy" in out


def test_full_scan_categories_outputs_json_and_resume(monkeypatch, capsys, tmp_path, clean_env):
    out_dir = tmp_path / "scan_out"

    # Mock passive sources and external tools for deterministic offline scan test
    monkeypatch.setattr(
        engine,
        "fetch_crtsh",
        lambda *a, **kw: [
            "api.example.com",
            "dead.example.com",
            "wc-guess.example.com",
            "https://bad.example.com/path",
            "otherdomain.net",
        ],
    )
    for fn_name in (
        "fetch_hackertarget", "fetch_certspotter", "fetch_rapiddns", "fetch_bufferover",
        "fetch_threatminer", "fetch_threatcrowd", "fetch_alienvault_subdomains", "fetch_leakix",
        "fetch_anubis_db", "fetch_urlscan_subdomains", "fetch_wayback_subdomains",
    ):
        monkeypatch.setattr(engine, fn_name, lambda *a, **kw: [])

    monkeypatch.setattr(engine, "attempt_zone_transfer", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "bruteforce_subdomains", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "permutation_scan", lambda *a, **kw: [])
    monkeypatch.setattr(engine, "resolve_host_to_ips", lambda h: ["203.0.113.10"] if h == "api.example.com" else [])
    monkeypatch.setattr(engine, "get_asns_from_ips", lambda *a, **kw: set())

    def mock_query(hostname, rdtype, ns, timeout):
        if rdtype != "A":
            return DnsStatus.NO_DATA, []
        if hostname.startswith("egwc-"):
            return DnsStatus.RESOLVED, ["198.51.100.77"]
        if hostname in ("example.com", "api.example.com"):
            return DnsStatus.RESOLVED, ["203.0.113.10"]
        if hostname == "wc-guess.example.com":
            return DnsStatus.RESOLVED, ["198.51.100.77"]
        return DnsStatus.NXDOMAIN, []

    monkeypatch.setattr(
        engine,
        "MultiResolver",
        lambda *a, **kw: MultiResolver(resolvers=["1.1.1.1"], use_system_first=False, query_fn=mock_query),
    )

    rc = main([
        "example.com",
        "--mode", "subdomains",
        "--no-external-tools",
        "--no-http-probe",
        "--json",
        "-o", str(out_dir),
    ])
    assert rc == 0
    cli_out = capsys.readouterr().out

    # Subdomains-only mode creates zero .txt/.tsv files; all findings are in CLI + HTML/DOCX/PDF/JSON
    assert list(out_dir.glob("*.txt")) == []
    assert list(out_dir.glob("*.tsv")) == []
    assert (out_dir / "report.html").is_file()
    assert (out_dir / "report.docx").is_file()
    assert (out_dir / "report.pdf").is_file()

    assert "DOMAINS & SUBDOMAINS (SEGMENTED)" in cli_out
    assert "api.example.com" in cli_out
    assert "dead.example.com" in cli_out
    assert "wc-guess.example.com" in cli_out
    assert "otherdomain.net" in cli_out
    assert "https://bad.example.com/path" in cli_out

    html_txt = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "api.example.com" in html_txt
    assert "wc-guess.example.com" in html_txt
    assert "otherdomain.net" in html_txt

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["valid_resolved"] == 2
    assert report["summary"]["valid_unresolved"] == 1
    assert report["summary"]["potential_wildcard"] == 1
    assert report["summary"]["rejected_candidates"] == 2

    # Resume test: ensure crt.sh is NOT called again for completed phase2_passive
    monkeypatch.setattr(engine, "fetch_crtsh", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Should not re-run phase2")))
    rc_resume = main([
        "example.com",
        "--mode", "subdomains",
        "--no-external-tools",
        "--no-http-probe",
        "--resume",
        "-o", str(out_dir),
    ])
    assert rc_resume == 0


def test_checkpoint_rejects_mismatched_target(tmp_path):
    cp_path = tmp_path / "scan_state.json"
    cp = ScanCheckpoint(cp_path, "alpha.com", "subdomains")
    cp.save()
    try:
        ScanCheckpoint.load(cp_path, "beta.com")
        assert False, "Expected ValueError on mismatched domain"
    except ValueError as exc:
        assert "alpha.com" in str(exc)
