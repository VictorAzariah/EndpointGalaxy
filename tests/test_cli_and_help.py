"""Tests for CLI parsing, aligned help output, version flag, and backward compatibility."""

from __future__ import annotations

import io
import re
import sys

import pytest

import endpoint_galaxy
from endpointgalaxy.__version__ import __version__
from endpointgalaxy.cli import build_parser, colorize_help_text, main
from endpointgalaxy.utils import configure_colors, strip_ansi


def test_help_menu_has_all_12_groups_and_color_preserves_alignment(capsys):
    parser = build_parser(prog="endpointgalaxy")
    buf = io.StringIO()
    parser.print_help(file=buf)
    help_text = buf.getvalue()

    expected_groups = [
        "1. General Options:",
        "2. Target and Scope:",
        "3. Subdomain Discovery:",
        "4. Company and Organization Discovery:",
        "5. DNS Options:",
        "6. Endpoint Discovery:",
        "7. HTTP Probing:",
        "8. API Configuration:",
        "9. Performance and Timeouts:",
        "10. Output and Reporting:",
        "11. Update and Version:",
        "12. Debugging:",
    ]
    for grp in expected_groups:
        assert grp in help_text

    # No ANSI escape codes in non-interactive help output
    assert "\x1b[" not in help_text
    assert "\n\n\n" not in help_text

    # Colorized help preserves exact alignment when ANSI codes are stripped
    configure_colors(True)
    try:
        colored = colorize_help_text(help_text)
        assert "\x1b[" in colored
        assert strip_ansi(colored) == help_text
    finally:
        configure_colors(None)


def test_new_cli_flags_check_tools_and_preflight(capsys):
    assert main(["--check-tools", "--offline", "--no-color"]) == 0
    tools_out = capsys.readouterr().out
    assert "| Tool" in tools_out
    assert "Common Crawl" in tools_out

    assert main(["--preflight", "--offline", "--no-color"]) == 0
    pre_out = capsys.readouterr().out
    assert "API Credential Preflight" in pre_out


def test_version_flag(capsys):
    rc = main(["--version"])
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert out == f"EndpointGalaxy {__version__}"


def test_all_cli_options_parse_correctly():
    parser = build_parser(prog="endpointgalaxy")
    args = parser.parse_args([
        "example.com",
        "--mode", "subdomains",
        "--quiet",
        "--no-color",
        "--strict-scope",
        "--include-unresolved",
        "--no-external-tools",
        "--no-amass-passive",
        "--no-amass-active",
        "--no-assetfinder",
        "--no-subfinder",
        "--no-findomain",
        "--no-passive-apis",
        "--company", "Acme Corp",
        "--no-recon",
        "--no-whois",
        "--no-dns-audit",
        "--no-reverse-ip",
        "--no-emails",
        "--no-github-recon",
        "--no-management",
        "--no-port-scan",
        "--nmap-max-hosts", "8",
        "--nmap-timeout", "180",
        "--no-zone-transfer",
        "--no-bruteforce",
        "--wordlist", "wl.txt",
        "--no-permutations",
        "--no-asn",
        "--no-takeover",
        "--dnsx-verify",
        "--no-dns-verify",
        "--resolvers", "res.txt",
        "--otx-limit", "50",
        "--urlscan-limit", "60",
        "--cc-index", "CC-MAIN-2026-47",
        "--no-robots",
        "--no-wayback",
        "--no-commoncrawl",
        "--no-crawl",
        "--crawl-depth", "4",
        "--crawl-max-pages", "250",
        "--no-js-secrets",
        "--js-max-files", "42",
        "--alive",
        "--no-http-probe",
        "--dir-scan", "auto",
        "--dir-wordlist", "dir_wl.txt",
        "--dir-max-targets", "5",
        "--dir-timeout", "90",
        "--nuclei",
        "--nuclei-severity", "critical,high,medium",
        "--nuclei-tags", "cve,exposure",
        "--nuclei-exclude-tags", "dos,fuzz",
        "--nuclei-templates", "templates/",
        "--nuclei-rate-limit", "30",
        "--nuclei-max-targets", "25",
        "--nuclei-timeout", "0",
        "--otx-key", "k1",
        "--urlscan-key", "k2",
        "--shodan-key", "k3",
        "--securitytrails-key", "k4",
        "--virustotal-key", "k5",
        "--fullhunt-key", "k6",
        "--binaryedge-key", "k7",
        "--chaos-key", "k8",
        "--censys-token", "censys_pat_val",
        "--censys-org-id", "11111111-2222-3333-4444-555555555555",
        "--censys-id", "k9",
        "--censys-secret", "k10",
        "--zoomeye-key", "k11",
        "--leakix-key", "k12",
        "--ipinfo-token", "k13",
        "--github-token", "k14",
        "--gitlab-token", "k16",
        "--hunter-key", "k15",
        "--threads", "15",
        "--domain-concurrency", "8",
        "--timeout", "9.5",
        "--dns-timeout", "2.5",
        "--retries", "3",
        "--output", "out_dir",
        "--json",
        "--resume",
        "--check-tools",
        "--update-tools",
        "--preflight",
        "--skip-preflight",
        "--verbose",
        "--debug",
        "--log-file", "scan.log",
        "--offline",
    ])
    assert args.domain == "example.com"
    assert args.mode == "subdomains"
    assert args.company == "Acme Corp"
    assert args.strict_scope is True
    assert args.include_unresolved is True
    assert args.no_passive_apis is True
    assert args.no_asn is True
    assert args.no_takeover is True
    assert args.cc_index == "CC-MAIN-2026-47"
    assert args.no_crawl is True
    assert args.crawl_depth == 4
    assert args.crawl_max_pages == 250
    assert args.no_js_secrets is True
    assert args.js_max_files == 42
    assert args.dir_scan == "auto"
    assert args.dir_wordlist == "dir_wl.txt"
    assert args.dir_max_targets == 5
    assert args.dir_timeout == 90
    assert args.nuclei is True
    assert args.nuclei_severity == "critical,high,medium"
    assert args.nuclei_tags == "cve,exposure"
    assert args.nuclei_exclude_tags == "dos,fuzz"
    assert args.nuclei_templates == "templates/"
    assert args.nuclei_rate_limit == 30
    assert args.nuclei_max_targets == 25
    assert args.nuclei_timeout == 0
    assert args.no_recon is True
    assert args.no_whois is True
    assert args.no_dns_audit is True
    assert args.no_reverse_ip is True
    assert args.no_emails is True
    assert args.no_github_recon is True
    assert args.no_management is True
    assert args.no_port_scan is True
    assert args.nmap_max_hosts == 8
    assert args.nmap_timeout == 180
    assert args.dnsx_verify is True
    assert args.no_dns_verify is True
    assert args.otx_limit == 50
    assert args.censys_token == "censys_pat_val"
    assert args.censys_org_id == "11111111-2222-3333-4444-555555555555"
    assert args.threads == 15
    assert args.timeout == 9.5
    assert args.dns_timeout == 2.5
    assert args.retries == 3
    assert args.output == "out_dir"
    assert args.json is True
    assert args.resume is True
    assert args.check_tools is True
    assert args.update_tools is True
    assert args.preflight is True
    assert args.skip_preflight is True
    assert args.debug is True
    assert args.offline is True


@pytest.mark.parametrize("bad_argv", [
    [],
    ["not_a_valid_domain"],
    ["192.168.1.1"],
    ["https://example.com/login"],
    ["example.com", "--threads", "0"],
    ["example.com", "--timeout", "0"],
    ["example.com", "--dns-timeout", "-1"],
    ["example.com", "--js-max-files", "0"],
    ["example.com", "--crawl-depth", "0"],
    ["example.com", "--crawl-max-pages", "0"],
    ["example.com", "--nmap-max-hosts", "0"],
    ["example.com", "--nmap-timeout", "2"],
    ["example.com", "--nmap-timeout", "-1"],
    ["example.com", "--dir-max-targets", "0"],
    ["example.com", "--dir-timeout", "5"],
    ["example.com", "--dir-scan", "invalid_tool"],
    ["example.com", "--nuclei-rate-limit", "0"],
    ["example.com", "--nuclei-max-targets", "0"],
    ["example.com", "--nuclei-timeout", "5"],
    ["example.com", "--nuclei-timeout", "-1"],
    ["example.com", "--nuclei-severity", "bogus"],
])
def test_invalid_cli_arguments_fail_cleanly(bad_argv):
    with pytest.raises(SystemExit) as exc:
        main(bad_argv)
    assert exc.value.code == 2


def test_legacy_endpoint_galaxy_exports_remain_available():
    assert endpoint_galaxy.__version__ == __version__
    assert callable(endpoint_galaxy.is_valid_hostname)
    assert callable(endpoint_galaxy.run_subdomain_discovery)
    assert callable(endpoint_galaxy.fetch_crtsh)
    assert callable(endpoint_galaxy.main)
    assert len(endpoint_galaxy.BUILTIN_WORDLIST) >= 600
